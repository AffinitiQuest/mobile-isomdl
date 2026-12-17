//! W3C Data Integrity proof verification for the cryptosuites GC Verify accepts on LDP credentials and
//! presentations, with keys of any algorithm [AnyVerifyingKey] supports:
//!
//! - `ecdsa-rdfc-2019` (P-256 / P-384) and `mldsa44-rdfc-2024` / `mldsa65-rdfc-2024` ([verify_rdfc_proof]): the
//!   holder's VP proof, and ML-DSA issuer proofs.
//! - `ecdsa-sd-2023` derived proofs on P-256 / P-384 ([verify_ecdsa_sd_2023]): issuer proofs.
//!
//! Specs: <https://www.w3.org/TR/vc-di-ecdsa/>, <https://w3c.github.io/vc-di-quantum-resistant/>. The hash follows the
//! key: SHA-256 for P-256 and ML-DSA-44, SHA-384 for P-384 and ML-DSA-65, and RDFC-1.0 uses the same hash for its
//! own blank-node labelling ([rdfc]). This mirrors wallet-core's `utils/data-integrity.ts` and realtime's issuer,
//! including the AQ `ecdsa-sd-2023` fork, whose proof-scoped key is on the issuer key's curve.
//!
//! JSON-LD contexts are resolved by ssi's static loader only (no network), as before.

pub mod rdfc;

use std::collections::HashMap;
use std::future::Future;

use rdf_types::{BlankIdBuf, LexicalQuad};
use serde_json::Value;
use sha2::{Digest, Sha256, Sha384};
use signature::Verifier;
use ssi_json_ld::{CompactJsonLd, ContextLoader, Expandable};
use ssi_rdf::{LdEnvironment, NQuadsStatement};

use crate::cose::verifying_key::{self, AnyVerifyingKey, RawSignature};
use rdfc::BlankNodeComponentsMut;

/// The hash of a Data Integrity cryptosuite, which RDFC-1.0 also uses.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DiHash {
    Sha256,
    Sha384,
}

impl DiHash {
    pub fn digest(self, data: &[u8]) -> Vec<u8> {
        match self {
            DiHash::Sha256 => Sha256::digest(data).to_vec(),
            DiHash::Sha384 => Sha384::digest(data).to_vec(),
        }
    }

    /// The hash a Data Integrity cryptosuite uses with this key, or `None` when no cryptosuite signs with it
    /// (P-521, ML-DSA-87).
    pub fn for_key(key: &AnyVerifyingKey) -> Option<Self> {
        match key {
            AnyVerifyingKey::P256(_) | AnyVerifyingKey::MlDsa44(_) => Some(DiHash::Sha256),
            AnyVerifyingKey::P384(_) | AnyVerifyingKey::MlDsa65(_) => Some(DiHash::Sha384),
            AnyVerifyingKey::P521(_) | AnyVerifyingKey::MlDsa87(_) => None,
        }
    }
}

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("malformed proof: {0}")]
    MalformedProof(String),
    #[error("JSON-LD processing failed: {0}")]
    JsonLd(String),
    #[error("unsupported cryptosuite {0}")]
    UnsupportedCryptosuite(String),
    #[error("cryptosuite {cryptosuite} cannot be used with a {key} key")]
    KeyMismatch { cryptosuite: String, key: &'static str },
    #[error("proofPurpose is {actual}, expected {expected}")]
    ProofPurpose { actual: String, expected: String },
    #[error(transparent)]
    Key(#[from] verifying_key::Error),
    #[error("{0}")]
    SignatureInvalid(String),
}

/// Run a Data Integrity future to completion on a new current-thread runtime, for synchronous callers. Must not be
/// called from inside a Tokio runtime.
pub fn block_on<F: Future>(future: F) -> Result<F::Output, Error> {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| Error::JsonLd(format!("could not start a runtime: {e}")))?;
    Ok(runtime.block_on(future))
}

/// The key of a DID document verification method: `publicKeyJwk` (EC or AKP) or `publicKeyMultibase` (Multikey).
pub fn key_from_verification_method(verification_method: &Value) -> Result<AnyVerifyingKey, Error> {
    if let Some(jwk) = verification_method.get("publicKeyJwk") {
        return Ok(AnyVerifyingKey::from_jwk(jwk)?);
    }
    if let Some(multibase) = verification_method.get("publicKeyMultibase").and_then(Value::as_str) {
        return Ok(AnyVerifyingKey::from_multikey(multibase)?);
    }
    Err(Error::MalformedProof(
        "verification method has neither publicKeyJwk nor publicKeyMultibase".into(),
    ))
}

async fn to_lexical_quads(document: &Value) -> Result<Vec<LexicalQuad>, Error> {
    let json: json_syntax::Value = serde_json::to_string(document)
        .map_err(|e| Error::JsonLd(e.to_string()))?
        .parse()
        .map_err(|e| Error::JsonLd(format!("{e:?}")))?;
    let loader = ContextLoader::empty().with_static_loader();
    let mut ld = LdEnvironment::default();
    let mut expanded = CompactJsonLd(json)
        .expand_with(&mut ld, &loader)
        .await
        .map_err(|e| Error::JsonLd(format!("expansion: {e}")))?;
    expanded.canonicalize();
    linked_data::to_lexical_quads_with(&mut ld.vocabulary, &mut ld.interpretation, &expanded)
        .map_err(|e| Error::JsonLd(format!("to RDF: {e:?}")))
}

/// RDFC-1.0 canonical N-Quads of a JSON-LD document with `hash` as RDFC's hash: sorted lines, each ending in "\n".
///
/// With `label_map`, each canonical blank node label (`c14n0`, …) is then replaced by its entry, and the lines are
/// sorted again (the label replacement canonicalization of `ecdsa-sd-2023`).
pub async fn canonicalize(
    document: &Value,
    hash: DiHash,
    label_map: Option<&HashMap<String, String>>,
) -> Result<Vec<String>, Error> {
    let quads = to_lexical_quads(document).await?;
    let mut lines = Vec::with_capacity(quads.len());
    for mut quad in rdfc::normalize(quads.iter().map(|q| q.as_lexical_quad_ref()), hash) {
        if let Some(label_map) = label_map {
            for label in quad.blank_node_components_mut() {
                let replacement = label_map.get(label.suffix()).ok_or_else(|| {
                    Error::MalformedProof(format!("label map has no entry for blank node {label}"))
                })?;
                *label = BlankIdBuf::from_suffix(replacement)
                    .map_err(|_| Error::MalformedProof(format!("invalid blank node label {replacement}")))?;
            }
        }
        lines.push(NQuadsStatement(&quad).to_string());
    }
    lines.sort();
    lines.dedup();
    Ok(lines)
}

/// A short name of a secured document for log lines: its `id`, or for a VP the `id` of its first credential.
pub fn document_label(secured: &Value) -> String {
    if let Some(id) = secured.get("id").and_then(Value::as_str) {
        return id.to_string();
    }
    match secured.pointer("/verifiableCredential/0/id").and_then(Value::as_str) {
        Some(id) => format!("VP for {id}"),
        None => "(no id)".to_string(),
    }
}

/// The secured document's `proof` object (a single proof; proof sets and chains are not supported).
fn single_proof(secured: &Value) -> Result<&Value, Error> {
    match secured.get("proof") {
        Some(proof @ Value::Object(_)) => Ok(proof),
        Some(Value::Array(_)) => Err(Error::MalformedProof("multiple proofs are not supported".into())),
        _ => Err(Error::MalformedProof("no proof".into())),
    }
}

fn proof_str<'a>(proof: &'a Value, name: &str) -> Result<&'a str, Error> {
    proof
        .get(name)
        .and_then(Value::as_str)
        .ok_or_else(|| Error::MalformedProof(format!("proof has no {name}")))
}

/// The document without its proof.
fn unsecured(secured: &Value) -> Value {
    let mut document = secured.clone();
    if let Some(object) = document.as_object_mut() {
        object.remove("proof");
    }
    document
}

/// The proof configuration: the proof without `proofValue`, under the document's `@context`.
fn proof_config(document: &Value, proof: &Value) -> Value {
    let mut config = proof.as_object().cloned().unwrap_or_default();
    config.remove("proofValue");
    match document.get("@context") {
        Some(context) => config.insert("@context".into(), context.clone()),
        None => config.remove("@context"),
    };
    Value::Object(config)
}

fn check_proof(proof: &Value, cryptosuite: &str, expected_purpose: &str) -> Result<(), Error> {
    let proof_type = proof_str(proof, "type")?;
    if proof_type != "DataIntegrityProof" {
        return Err(Error::MalformedProof(format!("proof type is {proof_type}, expected DataIntegrityProof")));
    }
    if proof_str(proof, "cryptosuite")? != cryptosuite {
        return Err(Error::MalformedProof(format!("proof cryptosuite is not {cryptosuite}")));
    }
    let purpose = proof_str(proof, "proofPurpose")?;
    if purpose != expected_purpose {
        return Err(Error::ProofPurpose { actual: purpose.into(), expected: expected_purpose.into() });
    }
    Ok(())
}

/// An ECDSA signature in the raw r‖s form [AnyVerifyingKey] expects; DER is accepted and converted.
fn raw_ecdsa_signature(key: &AnyVerifyingKey, signature: Vec<u8>) -> Vec<u8> {
    match key {
        AnyVerifyingKey::P256(_) if signature.len() != 64 => p256::ecdsa::Signature::from_der(&signature)
            .map(|s| s.to_bytes().to_vec())
            .unwrap_or(signature),
        AnyVerifyingKey::P384(_) if signature.len() != 96 => p384::ecdsa::Signature::from_der(&signature)
            .map(|s| s.to_bytes().to_vec())
            .unwrap_or(signature),
        _ => signature,
    }
}

/// The RDFC cryptosuites and the key each one needs.
fn rdfc_suite_accepts(cryptosuite: &str, key: &AnyVerifyingKey) -> Result<bool, Error> {
    Ok(match cryptosuite {
        "ecdsa-rdfc-2019" => matches!(key, AnyVerifyingKey::P256(_) | AnyVerifyingKey::P384(_)),
        "mldsa44-rdfc-2024" => matches!(key, AnyVerifyingKey::MlDsa44(_)),
        "mldsa65-rdfc-2024" => matches!(key, AnyVerifyingKey::MlDsa65(_)),
        other => return Err(Error::UnsupportedCryptosuite(other.into())),
    })
}

/// Verify the single proof of `secured` with an RDFC cryptosuite: `ecdsa-rdfc-2019` (P-256 / P-384 key, proofValue
/// multibase base58btc) or `mldsa44-rdfc-2024` / `mldsa65-rdfc-2024` (ML-DSA-44 / 65 key, proofValue multibase
/// base64url). The signed bytes are hash(RDFC(proof config)) ‖ hash(RDFC(document)); ECDSA hashes them again with
/// the curve's hash, ML-DSA signs them directly.
///
/// `key` must be the key of the proof's verification method, which the caller resolves. Returns the cryptosuite.
pub async fn verify_rdfc_proof(
    secured: &Value,
    key: &AnyVerifyingKey,
    expected_purpose: &str,
) -> Result<String, Error> {
    let proof = single_proof(secured)?;
    let cryptosuite = proof_str(proof, "cryptosuite")?;
    if !rdfc_suite_accepts(cryptosuite, key)? {
        return Err(Error::KeyMismatch { cryptosuite: cryptosuite.into(), key: key.name() });
    }
    check_proof(proof, cryptosuite, expected_purpose)?;
    let hash = DiHash::for_key(key).ok_or_else(|| Error::KeyMismatch { cryptosuite: cryptosuite.into(), key: key.name() })?;

    let proof_value = proof_str(proof, "proofValue")?;
    let signature = if cryptosuite == "ecdsa-rdfc-2019" {
        let b58 = proof_value
            .strip_prefix('z')
            .ok_or_else(|| Error::MalformedProof("an ECDSA proofValue must be multibase base58btc (z)".into()))?;
        let bytes = bs58::decode(b58)
            .into_vec()
            .map_err(|e| Error::MalformedProof(format!("proofValue is not base58btc: {e}")))?;
        raw_ecdsa_signature(key, bytes)
    } else {
        let b64 = proof_value
            .strip_prefix('u')
            .ok_or_else(|| Error::MalformedProof("an ML-DSA proofValue must be multibase base64url (u)".into()))?;
        base64_url::decode(b64).map_err(|e| Error::MalformedProof(format!("proofValue is not base64url: {e}")))?
    };

    let document = unsecured(secured);
    let mut hash_data = hash.digest(canonicalize(&proof_config(&document, proof), hash, None).await?.concat().as_bytes());
    hash_data.extend(hash.digest(canonicalize(&document, hash, None).await?.concat().as_bytes()));

    let label = document_label(secured);
    key.verify(&hash_data, &RawSignature(signature)).map_err(|_| {
        log::info!("[data_integrity] {label}: {cryptosuite} ({} key, {hash:?}) signature INVALID", key.name());
        Error::SignatureInvalid(format!("{cryptosuite} proof signature is not valid"))
    })?;
    log::info!(
        "[data_integrity] {label}: {cryptosuite} ({} key, {hash:?}, proofPurpose {expected_purpose}) signature verified",
        key.name()
    );
    Ok(cryptosuite.to_string())
}

/// The parts of an `ecdsa-sd-2023` derived proofValue: multibase base64url of 0xd95d01 followed by the CBOR array
/// [baseSignature, publicKey, signatures, compressedLabelMap, mandatoryIndexes].
struct DerivedProof {
    base_signature: Vec<u8>,
    public_key: Vec<u8>,
    signatures: Vec<Vec<u8>>,
    label_map: HashMap<String, String>,
    mandatory_indexes: Vec<usize>,
}

fn parse_derived_proof(proof_value: &str) -> Result<DerivedProof, Error> {
    use ciborium::value::Value as Cbor;
    let malformed = |what: &str| Error::MalformedProof(format!("ecdsa-sd-2023 proofValue: {what}"));

    let bytes = proof_value
        .strip_prefix('u')
        .ok_or_else(|| malformed("must be multibase base64url (u)"))
        .and_then(|b64| base64_url::decode(b64).map_err(|_| malformed("not base64url")))?;
    let payload = match bytes.split_at_checked(3) {
        Some(([0xd9, 0x5d, 0x01], payload)) => payload,
        Some(([0xd9, 0x5d, 0x00], _)) => return Err(malformed("is a base proof, which a holder must derive before presenting")),
        _ => return Err(malformed("has no ecdsa-sd-2023 derived proof header")),
    };
    let Cbor::Array(items) = ciborium::from_reader::<Cbor, _>(payload).map_err(|e| malformed(&format!("CBOR: {e}")))? else {
        return Err(malformed("is not a CBOR array"));
    };
    let [base_signature, public_key, signatures, label_map, mandatory_indexes]: [Cbor; 5] =
        items.try_into().map_err(|_| malformed("must have 5 elements"))?;

    let bytes_of = |value: Cbor, what: &str| match value {
        Cbor::Bytes(bytes) => Ok(bytes),
        _ => Err(malformed(&format!("{what} is not a byte string"))),
    };
    let Cbor::Array(signatures) = signatures else {
        return Err(malformed("signatures is not an array"));
    };
    let Cbor::Map(label_map) = label_map else {
        return Err(malformed("label map is not a map"));
    };
    let Cbor::Array(mandatory_indexes) = mandatory_indexes else {
        return Err(malformed("mandatoryIndexes is not an array"));
    };
    Ok(DerivedProof {
        base_signature: bytes_of(base_signature, "baseSignature")?,
        public_key: bytes_of(public_key, "publicKey")?,
        signatures: signatures
            .into_iter()
            .map(|s| bytes_of(s, "a filtered signature"))
            .collect::<Result<_, _>>()?,
        // compressed form: c14n index → HMAC digest; decompressed: "c14n<index>" → "u<base64url(digest)>"
        label_map: label_map
            .into_iter()
            .map(|(k, v)| {
                let Cbor::Integer(index) = k else {
                    return Err(malformed("label map key is not an integer"));
                };
                let index = u64::try_from(index).map_err(|_| malformed("label map key is negative"))?;
                Ok((format!("c14n{index}"), format!("u{}", base64_url::encode(&bytes_of(v, "a label")?))))
            })
            .collect::<Result<_, _>>()?,
        mandatory_indexes: mandatory_indexes
            .into_iter()
            .map(|i| match i {
                Cbor::Integer(i) => usize::try_from(i).map_err(|_| malformed("mandatory index is out of range")),
                _ => Err(malformed("mandatory index is not an integer")),
            })
            .collect::<Result<_, _>>()?,
    })
}

/// Verify an `ecdsa-sd-2023` derived proof (the selectively disclosed credential a holder presents) with the issuer's
/// P-256 or P-384 key:
///
/// - the proof-scoped public key in the proof is on the issuer key's curve, and that curve's hash (SHA-256 / SHA-384)
///   is used throughout, including RDFC;
/// - the document is canonicalized and its blank node labels replaced through the proof's label map, then split by
///   `mandatoryIndexes` into mandatory and non-mandatory N-Quads;
/// - the issuer's base signature covers hash(proof config) ‖ proof-scoped public key ‖ hash(mandatory N-Quads);
/// - each non-mandatory N-Quad, in order, has its own signature by the proof-scoped key.
pub async fn verify_ecdsa_sd_2023(secured: &Value, issuer_key: &AnyVerifyingKey) -> Result<(), Error> {
    const SUITE: &str = "ecdsa-sd-2023";
    let proof = single_proof(secured)?;
    check_proof(proof, SUITE, "assertionMethod")?;
    if !matches!(issuer_key, AnyVerifyingKey::P256(_) | AnyVerifyingKey::P384(_)) {
        return Err(Error::KeyMismatch { cryptosuite: SUITE.into(), key: issuer_key.name() });
    }
    let derived = parse_derived_proof(proof_str(proof, "proofValue")?)?;
    let proof_scoped_key = AnyVerifyingKey::from_multikey_bytes(&derived.public_key)?;
    if proof_scoped_key.name() != issuer_key.name() {
        return Err(Error::MalformedProof(format!(
            "{SUITE} proof-scoped key is {}, but the issuer key is {}",
            proof_scoped_key.name(),
            issuer_key.name()
        )));
    }
    let hash = DiHash::for_key(issuer_key).ok_or_else(|| Error::KeyMismatch { cryptosuite: SUITE.into(), key: issuer_key.name() })?;

    let document = unsecured(secured);
    let proof_hash = hash.digest(canonicalize(&proof_config(&document, proof), hash, None).await?.concat().as_bytes());
    let nquads = canonicalize(&document, hash, Some(&derived.label_map)).await?;

    if let Some(bad) = derived.mandatory_indexes.iter().find(|&&i| i >= nquads.len()) {
        return Err(Error::MalformedProof(format!(
            "mandatory index {bad} is out of range for {} N-Quads",
            nquads.len()
        )));
    }
    let (mut mandatory, mut non_mandatory) = (String::new(), Vec::new());
    for (index, nquad) in nquads.iter().enumerate() {
        if derived.mandatory_indexes.contains(&index) {
            mandatory.push_str(nquad);
        } else {
            non_mandatory.push(nquad);
        }
    }
    if derived.signatures.len() != non_mandatory.len() {
        return Err(Error::SignatureInvalid(format!(
            "{SUITE}: {} filtered signatures for {} non-mandatory N-Quads",
            derived.signatures.len(),
            non_mandatory.len()
        )));
    }

    let label = document_label(secured);
    log::info!(
        "[data_integrity] {label}: {SUITE} ({} key, {hash:?}): {} N-Quads, {} mandatory, {} disclosed with {} signatures, label map {} entries",
        issuer_key.name(),
        nquads.len(),
        derived.mandatory_indexes.len(),
        non_mandatory.len(),
        derived.signatures.len(),
        derived.label_map.len()
    );

    let mut base_signed = proof_hash;
    base_signed.extend_from_slice(&derived.public_key);
    base_signed.extend(hash.digest(mandatory.as_bytes()));
    issuer_key
        .verify(&base_signed, &RawSignature(derived.base_signature))
        .map_err(|_| {
            log::info!("[data_integrity] {label}: {SUITE} base signature INVALID");
            Error::SignatureInvalid(format!("{SUITE} base signature is not valid"))
        })?;

    for (index, (nquad, signature)) in non_mandatory.iter().zip(derived.signatures).enumerate() {
        proof_scoped_key
            .verify(nquad.as_bytes(), &RawSignature(signature))
            .map_err(|_| {
                log::info!("[data_integrity] {label}: {SUITE} signature {index} INVALID ({})", nquad.trim_end());
                Error::SignatureInvalid(format!("{SUITE} signature {index} is not valid ({})", nquad.trim_end()))
            })?;
    }
    log::info!(
        "[data_integrity] {label}: {SUITE} verified (base signature and {} disclosed-claim signatures)",
        non_mandatory.len()
    );
    Ok(())
}

#[cfg(test)]
mod tests;
