use crate::cbor;
use crate::cose;
use crate::cose::verifying_key::{AnyVerifyingKey, RawSignature};
use crate::definitions::device_response::LdpVcDocument;
use crate::definitions::device_response::MdocDocument;
use crate::definitions::device_response::W3cVcDocument;
use crate::definitions::issuer_signed;
use crate::definitions::x509::X5Chain;
use crate::definitions::DeviceAuth;
use crate::definitions::{Mso, DigestAlgorithm};
use crate::definitions::{
    device_signed::{DeviceAuthentication, W3CDeviceAuthentication}, helpers::Tag24, SessionTranscript180135,
};
use crate::presentation::reader::Error;
use anyhow::Result;
use elliptic_curve::generic_array::GenericArray;
use issuer_signed::IssuerSigned;
use p256::ecdsa::VerifyingKey;
use ssi_jwk::Params;
use ssi_jwk::JWK as SsiJwk;
use time::OffsetDateTime;
use std::str::FromStr;
use jsonwebtokens as jwts;
use jwts::{raw::{self, TokenSlices}};

/// Verify the issuer's COSE_Sign1 over the MSO with the document-signer certificate's key. The algorithm comes from
/// that key (ES256 / ES384 / ES512 / ML-DSA-44 / 65 / 87), and the protected header's `alg` must match it.
pub fn issuer_authentication(x5chain: X5Chain, issuer_signed: &IssuerSigned) -> Result<(), Error> {
    let signer_key = AnyVerifyingKey::from_certificate(x5chain.end_entity_certificate())
        .map_err(|e| Error::IssuerPublicKey(e.into()))?;
    let verification_result: cose::sign1::VerificationResult =
        issuer_signed
            .issuer_auth
            .verify::<AnyVerifyingKey, RawSignature>(&signer_key, None, None);
    verification_result
        .into_result()
        .map_err(Error::IssuerAuthentication)
}

/// Verifies that every issuer-signed item disclosed in `issuer_signed.namespaces`
/// hashes to the digest the issuer committed to in the MSO's `value_digests`
/// (ISO 18013-5 §9.1.2.5). `issuer_authentication` alone only proves the MSO bytes
/// are validly signed; this closes the loop back to the actual disclosed values.
pub fn verify_issuer_signed_item_digests(issuer_signed: &IssuerSigned) -> Result<(), Error> {
    use sha2::{Digest, Sha256, Sha384, Sha512};

    let Some(namespaces) = issuer_signed.namespaces.as_ref() else {
        return Ok(());
    };

    let mso_bytes = issuer_signed
        .issuer_auth
        .payload
        .as_ref()
        .ok_or(Error::DetachedIssuerAuth)?;
    let mso: Mso = cbor::from_slice::<Tag24<Mso>>(mso_bytes)
        .map_err(|_| Error::MSOParsing)?
        .into_inner();

    let mut failures: Vec<String> = Vec::new();

    for (namespace, items) in namespaces.iter() {
        let digest_ids = mso.value_digests.get(namespace);
        for item_bytes in items {
            let item = item_bytes.as_ref();
            match digest_ids.and_then(|ids| ids.get(&item.digest_id)) {
                None => failures.push(format!(
                    "{namespace}/{}: no digest commitment for digestID {:?}",
                    item.element_identifier, item.digest_id
                )),
                Some(expected_digest) => {
                    // Hash the full Tag24 (tag 24 + bstr header) encoding of the item,
                    // matching issuance::mdoc::digest_namespace exactly — NOT the bare
                    // IssuerSignedItem. Tag24's Serialize/Deserialize preserve the
                    // original wire bytes verbatim, so this reproduces exactly what
                    // the issuer hashed.
                    let encoded = cbor::to_vec(item_bytes).map_err(|_| Error::CborDecodingError)?;
                    let computed: Vec<u8> = match mso.digest_algorithm {
                        DigestAlgorithm::SHA256 => Sha256::digest(&encoded).to_vec(),
                        DigestAlgorithm::SHA384 => Sha384::digest(&encoded).to_vec(),
                        DigestAlgorithm::SHA512 => Sha512::digest(&encoded).to_vec(),
                    };
                    if computed.as_slice() != expected_digest.as_ref() {
                        failures.push(format!(
                            "{namespace}/{}: digest mismatch for digestID {:?}",
                            item.element_identifier, item.digest_id
                        ));
                    }
                }
            }
        }
    }

    if failures.is_empty() {
        Ok(())
    } else {
        Err(Error::MdocAuth(format!(
            "issuer-signed item digest verification failed: {}",
            failures.join("; ")
        )))
    }
}

pub fn w3c_device_authentication(
    document: &W3cVcDocument,
    session_transcript: SessionTranscript180135,
) -> Result<(), Error> {
    let jwt = document.jwt.clone();
    // SD-JWT format: base_jwt~disclosure1~...~kb_jwt — extract only the base JWT.
    let base_jwt = jwt.split('~').next().unwrap_or(&jwt);

    let TokenSlices{claims,..} = raw::split_token(base_jwt).map_err(|e| {
        log::info!("[w3c_device_auth] failed to split JWT: {e:?}");
        Error::ParsingError
    })?;
    let raw_claim = raw::decode_json_token_slice(claims).map_err(|e| {
        log::info!("[w3c_device_auth] failed to decode JWT payload: {e:?}");
        Error::ParsingError
    })?;
    let payload_object = raw_claim.as_object().ok_or_else(|| {
        log::info!("[w3c_device_auth] JWT payload is not a JSON object");
        Error::ParsingError
    })?;

    // Support two key-binding formats:
    //  - SD-JWT VC (draft-ietf-oauth-sd-jwt-vc): device key in cnf.jwk (RFC 7800)
    //  - VCDM 1.1 JWT-VC: device key in vc.credentialSubject.id as a did:jwk URI
    let binding_key_jwk: serde_json::Value = if let Some(cnf) = payload_object.get("cnf") {
        cnf.get("jwk").cloned().ok_or_else(|| {
            log::info!("[w3c_device_auth] cnf present but no jwk field; cnf={cnf}");
            Error::ParsingError
        })?
    } else {
        let vc = payload_object.get("vc").and_then(|v| v.as_object()).ok_or_else(|| {
            log::info!("[w3c_device_auth] no cnf and no vc claim in payload");
            Error::ParsingError
        })?;
        let credential_subject = vc.get("credentialSubject").and_then(|v| v.as_object()).ok_or_else(|| {
            log::info!("[w3c_device_auth] no credentialSubject in vc");
            Error::ParsingError
        })?;
        let jwk_did = credential_subject.get("id").and_then(|v| v.as_str()).ok_or_else(|| {
            log::info!("[w3c_device_auth] no id in credentialSubject");
            Error::ParsingError
        })?;
        // did:jwk:<base64url(JWK)>, optionally with a #0 fragment
        let key_part = jwk_did.strip_prefix("did:jwk:").map(|k| k.split('#').next().unwrap_or(k)).ok_or_else(|| {
            log::info!("[w3c_device_auth] credentialSubject.id is not a did:jwk: {jwk_did}");
            Error::ParsingError
        })?;
        let jwk_bytes = base64_url::decode(key_part).map_err(|e| {
            log::info!("[w3c_device_auth] base64url decode of did:jwk key failed: {e:?}");
            Error::ParsingError
        })?;
        serde_json::from_slice(&jwk_bytes).map_err(|e| {
            log::info!("[w3c_device_auth] did:jwk key is not JSON: {e:?}");
            Error::ParsingError
        })?
    };

    // EC P-256 / P-384 / P-521 or AKP ML-DSA; the DeviceSignature's COSE alg must match the key.
    let verifying_key = AnyVerifyingKey::from_jwk(&binding_key_jwk).map_err(|e| {
        log::info!("[w3c_device_auth] unsupported binding key: {e}");
        Error::MdocAuth(format!("Unsupported device_key: {e}"))
    })?;
    match &document.device_auth {
        DeviceAuth::DeviceSignature(device_signature) => {
            let detached_payload = Tag24::new(W3CDeviceAuthentication::new(session_transcript, document.doc_type.clone()))
                .map_err(|_| Error::CborDecodingError)?;
            let cbor_payload = cbor::to_vec(&detached_payload)?;
            log::info!(
                "[w3c_device_auth] doc_type={:?}, key={}, detached_payload_hex={}",
                document.doc_type,
                verifying_key.jose_alg(),
                hex::encode(&cbor_payload)
            );
            let label = ["/jti", "/vc/id", "/vct"]
                .iter()
                .find_map(|ptr| raw_claim.pointer(ptr).and_then(|v| v.as_str()))
                .unwrap_or("(no id)");
            let format = if jwt.contains('~') { "SD-JWT" } else { "JWT VC" };
            let result = device_signature.verify::<AnyVerifyingKey, RawSignature>(&verifying_key, Some(&cbor_payload), None);
            if !result.is_success() {
                log::info!("[w3c_device_auth] {format} {label}: holder binding FAILED ({} holder key): {result:?}", verifying_key.jose_alg());
                Err(Error::ParsingError)?
            } else {
                log::info!(
                    "[w3c_device_auth] {format} {label}: holder binding VERIFIED ({} holder key, DeviceSignature over this session)",
                    verifying_key.jose_alg()
                );
                Ok(())
            }
        }
        DeviceAuth::DeviceMac(_) => {
            log::info!("[w3c_device_auth] DeviceMac not supported");
            Err(Error::Unsupported)
        }
    }
}

/// Recursively sort all JSON object keys in Unicode code-point order,
/// producing a value suitable for JCS (RFC 8785) canonicalization.
fn jcs_sort(value: &serde_json::Value) -> serde_json::Value {
    use std::collections::BTreeMap;
    match value {
        serde_json::Value::Object(map) => {
            let sorted: BTreeMap<_, _> = map
                .iter()
                .map(|(k, v)| (k.clone(), jcs_sort(v)))
                .collect();
            serde_json::Value::Object(sorted.into_iter().collect())
        }
        serde_json::Value::Array(arr) => {
            serde_json::Value::Array(arr.iter().map(jcs_sort).collect())
        }
        other => other.clone(),
    }
}

pub fn ldp_vc_device_authentication(
    document: &LdpVcDocument,
    session_transcript: SessionTranscript180135,
) -> Result<(), Error> {
    use sha2::{Sha256, Digest};

    // Step 1: CBOR-encode the session transcript.
    // Clone before consuming so we can reuse it when building DeviceAuthentication (ecdsa-rdfc-2019).
    let session_transcript_cbor = crate::cbor::to_vec(&session_transcript)
        .map_err(|_| Error::CborDecodingError)?;
    // transcript_cbor = CBOR(Tag24(SessionTranscript)) — used by ecdsa-jcs-2019 SHA-256 challenge.
    let transcript_cbor = crate::cbor::to_vec(
        &Tag24::new(session_transcript).map_err(|_| Error::CborDecodingError)?
    ).map_err(|_| Error::CborDecodingError)?;

    // Step 2: Parse the VP JSON stored in ldp_vc.
    let vp: serde_json::Value = serde_json::from_str(&document.ldp_vc)
        .map_err(|_| Error::ParsingError)?;

    // Step 3: Extract the outer VP proof.
    let proof = vp.get("proof").ok_or(Error::ParsingError)?;

    // Step 3a: Read cryptosuite early — needed to pick the right challenge format.
    let cryptosuite = proof
        .get("cryptosuite")
        .and_then(|v| v.as_str())
        .ok_or_else(|| {
            log::info!("[ldp_vc_device_auth] ParsingError: proof.cryptosuite missing — proof keys: {:?}",
                proof.as_object().map(|o| o.keys().collect::<Vec<_>>()));
            Error::ParsingError
        })?;
    log::info!("[ldp_vc_device_auth] cryptosuite: {cryptosuite}");

    // Step 3b: Compute expected challenge based on cryptosuite.
    //
    //   ecdsa-jcs-2019: hex(SHA-256(CBOR(Tag24(SessionTranscript))))
    //
    //   ecdsa-rdfc-2019: hex(CBOR(Tag24(DeviceAuthentication))) per ISO 18013-7 §9.1.3
    //     DeviceAuthentication = ["DeviceAuthentication", SessionTranscript, DocType, Tag24(CBOR({}))]
    //     DeviceNamespacesBytes is an empty map (no namespaces in W3C credentials).
    let expected_challenge = match cryptosuite {
        "ecdsa-jcs-2019" => hex::encode(Sha256::digest(&transcript_cbor)),
        _ => {
            // Parse the raw session transcript CBOR bytes into a ciborium Value so it
            // can be embedded inside the DeviceAuthentication array.
            let transcript_value: ciborium::value::Value =
                ciborium::de::from_reader(session_transcript_cbor.as_slice())
                    .map_err(|_| Error::CborDecodingError)?;

            // Tag24(bstr(CBOR({}))) — empty DeviceNamespacesBytes placeholder.
            // CBOR({}) = 0xa0 (empty map), so the bstr payload is a single byte.
            let device_namespaces_tag24 = ciborium::value::Value::Tag(
                24,
                Box::new(ciborium::value::Value::Bytes(vec![0xa0])),
            );

            // DeviceAuthentication = ["DeviceAuthentication", SessionTranscript, DocType, Tag24(CBOR({}))]
            let device_authentication = ciborium::value::Value::Array(vec![
                ciborium::value::Value::Text("DeviceAuthentication".to_string()),
                transcript_value,
                ciborium::value::Value::Text(document.doc_type.clone()),
                device_namespaces_tag24,
            ]);

            let device_auth_tag24_cbor = crate::cbor::to_vec(
                &Tag24::new(device_authentication).map_err(|_| Error::CborDecodingError)?
            ).map_err(|_| Error::CborDecodingError)?;

            hex::encode(&device_auth_tag24_cbor)
        }
    };

    // Step 3c: Validate challenge.
    let challenge = proof.get("challenge").and_then(|v| v.as_str()).ok_or(Error::ParsingError)?;
    if challenge != expected_challenge {
        return Err(Error::MdocAuth(format!(
            "VP challenge mismatch: got {challenge}, expected {expected_challenge}"
        )));
    }

    // Step 4: Extract the holder DID from the verificationMethod (always did:jwk:).
    let vm = proof.get("verificationMethod").and_then(|v| v.as_str()).ok_or(Error::ParsingError)?;
    let did_part = vm.split('#').next().ok_or(Error::ParsingError)?;
    if !did_part.starts_with("did:jwk:") {
        return Err(Error::MdocAuth("VP verificationMethod must be a did:jwk DID".to_string()));
    }

    // Step 4b: Holder binding — the VP signer must be the credential's subject.
    let inner_vc = vp
        .get("verifiableCredential")
        .and_then(|v| v.as_array())
        .and_then(|a| a.first())
        .ok_or_else(|| {
            log::info!("[ldp_vc_device_auth] ParsingError: verifiableCredential[0] missing or not an array");
            Error::ParsingError
        })?;
    let subject_id = inner_vc
        .get("credentialSubject")
        .and_then(|s| s.get("id"))
        .and_then(|v| v.as_str())
        .ok_or_else(|| {
            log::info!("[ldp_vc_device_auth] ParsingError: credentialSubject.id missing — inner_vc credentialSubject: {:?}",
                inner_vc.get("credentialSubject"));
            Error::ParsingError
        })?;
    if did_part != subject_id {
        return Err(Error::MdocAuth(format!(
            "Holder binding failed: verificationMethod ({did_part}) != credentialSubject.id ({subject_id})"
        )));
    }

    // Step 5: Dispatch on cryptosuite for signature verification (read in step 3a).

    match cryptosuite {
        "ecdsa-jcs-2019" => {
            // Step 5a: Build P-256 verifying key from the holder JWK embedded in did:jwk:.
            let key_b64 = &did_part[8..];
            let jwk_bytes = base64_url::decode(key_b64).map_err(|_| Error::ParsingError)?;
            let jwk_str = String::from_utf8(jwk_bytes).map_err(|_| Error::ParsingError)?;
            let holder_jwk: SsiJwk = SsiJwk::from_str(&jwk_str).map_err(|_| Error::ParsingError)?;

            let verifying_key = match holder_jwk.params {
                Params::EC(ref p) => {
                    let x = p.x_coordinate.as_ref().ok_or(Error::ParsingError)?;
                    let y = p.y_coordinate.as_ref().ok_or(Error::ParsingError)?;
                    let encoded_point = p256::EncodedPoint::from_affine_coordinates(
                        GenericArray::from_slice(x.0.as_slice()),
                        GenericArray::from_slice(y.0.as_slice()),
                        false,
                    );
                    VerifyingKey::from_encoded_point(&encoded_point)
                        .map_err(|_| Error::ParsingError)?
                }
                _ => return Err(Error::MdocAuth("VP holder key must be P-256 EC".to_string())),
            };

            // Step 5b: JCS canonicalization + SHA-256 + ECDSA verify.
            let mut proof_config = proof.clone();
            if let Some(obj) = proof_config.as_object_mut() {
                obj.remove("proofValue");
            }
            let mut unsigned_vp = vp.clone();
            if let Some(obj) = unsigned_vp.as_object_mut() {
                obj.remove("proof");
            }

            let canonical_proof_config = serde_json::to_string(&jcs_sort(&proof_config))
                .map_err(|_| Error::ParsingError)?;
            let canonical_document = serde_json::to_string(&jcs_sort(&unsigned_vp))
                .map_err(|_| Error::ParsingError)?;


            let hash_proof_config = Sha256::digest(canonical_proof_config.as_bytes());
            let hash_document = Sha256::digest(canonical_document.as_bytes());


            let mut verify_data = Vec::with_capacity(64);
            verify_data.extend_from_slice(&hash_proof_config);
            verify_data.extend_from_slice(&hash_document);


            let proof_value = proof.get("proofValue").and_then(|v| v.as_str())
                .ok_or(Error::ParsingError)?;
            if !proof_value.starts_with('z') {
                return Err(Error::MdocAuth(
                    "proofValue must use multibase base58btc (z prefix)".to_string(),
                ));
            }
            let sig_bytes = bs58::decode(&proof_value[1..]).into_vec()
                .map_err(|_| Error::ParsingError)?;


            use p256::ecdsa::signature::Verifier;
            let signature = if sig_bytes.len() == 64 {
                p256::ecdsa::Signature::try_from(sig_bytes.as_slice())
                    .map_err(|_| Error::ParsingError)?
            } else {
                p256::ecdsa::Signature::from_der(&sig_bytes)
                    .map_err(|_| Error::ParsingError)?
            };

            verifying_key.verify(&verify_data, &signature)
                .map_err(|_| Error::MdocAuth("VP holder proof signature verification failed".to_string()))
        }
        // The wallet's VP proof (vp-builder signLdpVP): ecdsa-rdfc-2019 for ES256 / ES384 holder keys,
        // mldsa44/65-rdfc-2024 for ML-DSA-44 / 65. The suite must match the did:jwk key, whose hash it uses.
        "ecdsa-rdfc-2019" | "mldsa44-rdfc-2024" | "mldsa65-rdfc-2024" => {
            let jwk_bytes = base64_url::decode(&did_part["did:jwk:".len()..]).map_err(|_| Error::ParsingError)?;
            let holder_jwk: serde_json::Value = serde_json::from_slice(&jwk_bytes).map_err(|_| Error::ParsingError)?;
            let holder_key = AnyVerifyingKey::from_jwk(&holder_jwk)
                .map_err(|e| Error::MdocAuth(format!("VP holder key: {e}")))?;
            let label = crate::data_integrity::document_label(&vp);
            let result = crate::data_integrity::block_on(crate::data_integrity::verify_rdfc_proof(&vp, &holder_key, "authentication"))
                .map_err(|e| Error::MdocAuth(e.to_string()))?
                .map(|_| ())
                .map_err(|e| Error::MdocAuth(format!("VP holder proof ({cryptosuite}): {e}")));
            match &result {
                Ok(()) => log::info!("[ldp_vc_device_auth] {label}: holder binding VERIFIED ({cryptosuite}, {} holder key, challenge matches session)", holder_key.name()),
                Err(e) => log::info!("[ldp_vc_device_auth] {label}: holder binding FAILED: {e:?}"),
            }
            result
        }
        other => Err(Error::MdocAuth(format!(
            "Unsupported holder binding cryptosuite: {other}"
        ))),
    }
}

pub fn check_expiry(document: &MdocDocument) -> Result<(), Error> {
    let mso_bytes = document
        .issuer_signed
        .issuer_auth
        .payload
        .as_ref()
        .ok_or(Error::DetachedIssuerAuth)?;
    let mso: Tag24<Mso> = cbor::from_slice(mso_bytes).map_err(|_| Error::MSOParsing)?;
    let validity_info = mso.into_inner().validity_info;
    if validity_info.valid_until.to_utc().gt(&OffsetDateTime::now_utc()) {
        return Ok(());
    } else {
        return Err(Error::CredentialExpired);
    }
}

pub fn device_authentication(
    document: &MdocDocument,
    session_transcript: SessionTranscript180135,
) -> Result<(), Error> {
    let mso_bytes = document
        .issuer_signed
        .issuer_auth
        .payload
        .as_ref()
        .ok_or(Error::DetachedIssuerAuth)?;
    let mso: Tag24<Mso> = cbor::from_slice(mso_bytes).map_err(|_| Error::MSOParsing)?;
    let device_key = mso.into_inner().device_key_info.device_key;
    // EC2 P-256 / P-384 / P-521 or AKP ML-DSA (the post-quantum profile); the DeviceSignature's `alg` must match.
    let verifying_key = AnyVerifyingKey::from_cose_key(&device_key)
        .map_err(|e| Error::MdocAuth(format!("Unsupported device_key: {e}")))?;
    let namespaces_bytes = &document.device_signed.namespaces;
    let device_auth: &DeviceAuth = &document.device_signed.device_auth;

    match device_auth {
        DeviceAuth::DeviceSignature(device_signature) => {
            let detached_payload = Tag24::new(DeviceAuthentication::new(
                session_transcript,
                document.doc_type.clone(),
                namespaces_bytes.clone(),
            ))
            .map_err(|_| Error::CborDecodingError)?;
            let external_aad = None;
            let cbor_payload = cbor::to_vec(&detached_payload)?;
            let result = device_signature.verify::<AnyVerifyingKey, RawSignature>(
                &verifying_key,
                Some(&cbor_payload),
                external_aad,
            );
            if !result.is_success() {
                log::info!(
                    "[mdoc_device_auth] {}: holder binding FAILED ({} device key): {result:?}",
                    document.doc_type,
                    verifying_key.jose_alg()
                );
                Err(Error::ParsingError)?
            } else {
                log::info!(
                    "[mdoc_device_auth] {}: holder binding VERIFIED ({} device key, DeviceSignature over this session)",
                    document.doc_type,
                    verifying_key.jose_alg()
                );
                Ok(())
            }
        }
        DeviceAuth::DeviceMac(_) => {
            log::info!("[mdoc_device_auth] {}: DeviceMac is not supported", document.doc_type);
            Err(Error::Unsupported)
            // send not yet supported error
        }
    }
}

/// Issuer and device authentication with every algorithm the AQ wallet and issuer use (ES256 / ES384 / ES512,
/// ML-DSA-65 / 87), against fixtures from the real producers:
/// - `issuer_signed_dpl_*.cbor`: DPL mdocs issued by realtime (dev, 2026-12) — one with an ES256 issuer and an ML-DSA-65
///   device key, one all ML-DSA-65 (issuer, certificate chain, device key); SHA-384 digests.
/// - `device_response_*.json`: DeviceResponses built by wallet-core (@owf/mdoc 0.11 + @aq/owf-cose) over a QR-handover
///   session transcript with a real AQ wallet DeviceEngagement, plus a second transcript from another reader key.
#[cfg(test)]
mod post_quantum_test {
    use coset::Label;
    use der::{Decode, Encode};

    use super::*;
    use crate::definitions::device_response::{Document, DeviceResponse};
    use crate::definitions::x509::validation::signature::issuer_signed_subject;
    use crate::definitions::x509::x5chain::X5CHAIN_COSE_HEADER_LABEL;

    const DPL_ES256_ISSUER: &[u8] = include_bytes!("../../../test/presentation/pq/issuer_signed_dpl_es256_issuer.cbor");
    const DPL_ML_DSA_65: &[u8] = include_bytes!("../../../test/presentation/pq/issuer_signed_dpl_ml_dsa_65.cbor");

    fn x5chain_value(issuer_signed: &IssuerSigned) -> ciborium::Value {
        issuer_signed
            .issuer_auth
            .unprotected
            .rest
            .iter()
            .find(|(label, _)| label == &Label::Int(X5CHAIN_COSE_HEADER_LABEL))
            .map(|(_, value)| value.clone())
            .expect("issuerAuth has an x5chain")
    }

    fn certificates(issuer_signed: &IssuerSigned) -> Vec<x509_cert::Certificate> {
        match x5chain_value(issuer_signed) {
            ciborium::Value::Array(certs) => certs
                .into_iter()
                .map(|c| x509_cert::Certificate::from_der(c.as_bytes().expect("bstr")).expect("certificate"))
                .collect(),
            ciborium::Value::Bytes(cert) => vec![x509_cert::Certificate::from_der(&cert).expect("certificate")],
            other => panic!("unexpected x5chain {other:?}"),
        }
    }

    fn check_realtime_dpl(bytes: &[u8], device_key_alg: coset::iana::Algorithm) {
        let issuer_signed: IssuerSigned = cbor::from_slice(bytes).expect("IssuerSigned decodes");
        let mso: Tag24<Mso> = cbor::from_slice(issuer_signed.issuer_auth.payload.as_ref().unwrap()).expect("MSO decodes");
        let device_key = &mso.as_ref().device_key_info.device_key;
        assert_eq!(device_key.signature_algorithm(), Some(device_key_alg));
        // the device key is a usable public key
        AnyVerifyingKey::from_cose_key(device_key).expect("device key decodes");

        let x5chain = X5Chain::from_cbor(x5chain_value(&issuer_signed)).expect("x5chain");
        issuer_authentication(x5chain, &issuer_signed).expect("issuer signature verifies");
        verify_issuer_signed_item_digests(&issuer_signed).expect("SHA-384 item digests verify");

        let certs = certificates(&issuer_signed);
        assert!(certs.len() >= 2, "x5chain carries the document signer and its CA");
        assert!(issuer_signed_subject(&certs[0], &certs[1]), "document signer is signed by its CA");
        assert!(!issuer_signed_subject(&certs[1], &certs[0]), "the CA is not signed by the document signer");
    }

    #[test]
    fn realtime_dpl_es256_issuer_ml_dsa_device_key() {
        check_realtime_dpl(DPL_ES256_ISSUER, coset::iana::Algorithm::ML_DSA_65);
    }

    #[test]
    fn realtime_dpl_all_ml_dsa_65() {
        check_realtime_dpl(DPL_ML_DSA_65, coset::iana::Algorithm::ML_DSA_65);
    }

    #[test]
    fn issuer_authentication_rejects_a_tampered_ml_dsa_mso() {
        let mut issuer_signed: IssuerSigned = cbor::from_slice(DPL_ML_DSA_65).unwrap();
        let x5chain = X5Chain::from_cbor(x5chain_value(&issuer_signed)).unwrap();
        let signature = &mut issuer_signed.issuer_auth.inner.signature;
        signature[100] ^= 0x01;
        assert!(issuer_authentication(x5chain, &issuer_signed).is_err());
    }

    #[test]
    fn ml_dsa_certificate_does_not_verify_with_the_wrong_algorithm_oid() {
        let issuer_signed: IssuerSigned = cbor::from_slice(DPL_ML_DSA_65).unwrap();
        let certs = certificates(&issuer_signed);
        let ca_key = AnyVerifyingKey::from_certificate(&certs[1]).unwrap();
        let tbs = certs[0].tbs_certificate.to_der().unwrap();
        let ecdsa_with_sha256 = der::asn1::ObjectIdentifier::new_unwrap("1.2.840.10045.4.3.2");
        assert!(ca_key.verify_x509_signature(&ecdsa_with_sha256, &tbs, certs[0].signature.as_bytes().unwrap()).is_err());
    }

    struct DeviceFixture {
        document: MdocDocument,
        session_transcript: SessionTranscript180135,
        other_session_transcript: SessionTranscript180135,
    }

    fn device_fixture(json: &str) -> DeviceFixture {
        let fixture: serde_json::Value = serde_json::from_str(json).unwrap();
        let bytes = |field: &str| hex::decode(fixture[field].as_str().unwrap()).unwrap();
        let response: DeviceResponse = cbor::from_slice(&bytes("device_response")).expect("DeviceResponse decodes");
        let document = match response.documents.expect("documents").into_inner().remove(0) {
            Document::MsoMdoc(doc) => doc,
            _ => panic!("expected an mdoc"),
        };
        DeviceFixture {
            document,
            session_transcript: cbor::from_slice(&bytes("session_transcript")).expect("session transcript decodes"),
            other_session_transcript: cbor::from_slice(&bytes("other_session_transcript")).expect("session transcript decodes"),
        }
    }

    fn check_device_authentication(json: &str) {
        let f = device_fixture(json);
        device_authentication(&f.document, f.session_transcript).expect("device signature verifies");
        assert!(
            device_authentication(&f.document, f.other_session_transcript).is_err(),
            "device signature must not verify for another session"
        );
        // the wallet-core issuer side checks too (ES256 issuer, SHA-384 digests)
        let x5chain = X5Chain::from_cbor(x5chain_value(&f.document.issuer_signed)).unwrap();
        issuer_authentication(x5chain, &f.document.issuer_signed).expect("issuer signature verifies");
        verify_issuer_signed_item_digests(&f.document.issuer_signed).expect("item digests verify");
    }

    #[test]
    fn device_authentication_es256() {
        check_device_authentication(include_str!("../../../test/presentation/pq/device_response_es256.json"));
    }

    #[test]
    fn device_authentication_es384() {
        check_device_authentication(include_str!("../../../test/presentation/pq/device_response_es384.json"));
    }

    #[test]
    fn device_authentication_es512() {
        check_device_authentication(include_str!("../../../test/presentation/pq/device_response_es512.json"));
    }

    #[test]
    fn device_authentication_ml_dsa_65() {
        check_device_authentication(include_str!("../../../test/presentation/pq/device_response_ml_dsa_65.json"));
    }

    #[test]
    fn device_authentication_ml_dsa_87() {
        check_device_authentication(include_str!("../../../test/presentation/pq/device_response_ml_dsa_87.json"));
    }

    #[test]
    fn device_authentication_rejects_a_tampered_ml_dsa_signature() {
        let mut f = device_fixture(include_str!("../../../test/presentation/pq/device_response_ml_dsa_65.json"));
        match &mut f.document.device_signed.device_auth {
            DeviceAuth::DeviceSignature(signature) => signature.inner.signature[200] ^= 0x01,
            DeviceAuth::DeviceMac(_) => panic!("expected a DeviceSignature"),
        }
        assert!(device_authentication(&f.document, f.session_transcript).is_err());
    }

    #[test]
    fn ml_dsa_device_key_reports_its_cose_algorithm() {
        use crate::cose::SignatureAlgorithm;
        use crate::definitions::device_key::cose_key::{AkpAlgorithm, CoseKey};
        for (alg, len, iana) in [
            (AkpAlgorithm::MlDsa44, 1312, coset::iana::Algorithm::ML_DSA_44),
            (AkpAlgorithm::MlDsa65, 1952, coset::iana::Algorithm::ML_DSA_65),
            (AkpAlgorithm::MlDsa87, 2592, coset::iana::Algorithm::ML_DSA_87),
        ] {
            let key = CoseKey::AKP { alg, pub_key: vec![0u8; len] };
            assert_eq!(AnyVerifyingKey::from_cose_key(&key).unwrap().algorithm(), iana);
            // a public key of another parameter set's length is rejected
            let wrong = CoseKey::AKP { alg, pub_key: vec![0u8; len + 1] };
            assert!(AnyVerifyingKey::from_cose_key(&wrong).is_err());
            // AKP COSE_Key CBOR round trip
            let roundtrip: CoseKey = cbor::from_slice(&cbor::to_vec(&key).unwrap()).unwrap();
            assert_eq!(roundtrip, key);
        }
    }

    // ── JWT VC / SD-JWT holder binding over BLE (COSE DeviceSignature over W3CDeviceAuthentication) ──────────────
    //
    // Fixtures `w3c_{jwt_vc,sd_jwt}_holder_<alg>.json`: DeviceResponses built by wallet-core's
    // ProximityPresentationService.buildNonMdocDocument with a holder key of each algorithm; the binding key is the
    // credentialSubject did:jwk (JWT VC) or cnf.jwk (SD-JWT).

    fn w3c_fixture(json: &str) -> (W3cVcDocument, SessionTranscript180135, SessionTranscript180135) {
        let fixture: serde_json::Value = serde_json::from_str(json).unwrap();
        let bytes = |field: &str| hex::decode(fixture[field].as_str().unwrap()).unwrap();
        let response: DeviceResponse = cbor::from_slice(&bytes("device_response")).expect("DeviceResponse decodes");
        let document = match response.documents.expect("documents").into_inner().remove(0) {
            Document::W3cVc(doc) => doc,
            _ => panic!("expected a W3C (JWT / SD-JWT) document"),
        };
        (
            document,
            cbor::from_slice(&bytes("session_transcript")).unwrap(),
            cbor::from_slice(&bytes("other_session_transcript")).unwrap(),
        )
    }

    fn check_w3c_holder(json: &str) {
        let (document, transcript, other) = w3c_fixture(json);
        w3c_device_authentication(&document, transcript).expect("holder COSE signature verifies");
        assert!(w3c_device_authentication(&document, other).is_err(), "must not verify for another session");
    }

    macro_rules! w3c_holder_tests {
        ($($name:ident => $file:literal),* $(,)?) => {$(
            #[test]
            fn $name() {
                check_w3c_holder(include_str!(concat!("../../../test/presentation/pq/", $file)));
            }
        )*};
    }

    w3c_holder_tests! {
        jwt_vc_holder_es256 => "w3c_jwt_vc_holder_es256.json",
        jwt_vc_holder_es384 => "w3c_jwt_vc_holder_es384.json",
        jwt_vc_holder_es512 => "w3c_jwt_vc_holder_es512.json",
        jwt_vc_holder_ml_dsa_65 => "w3c_jwt_vc_holder_ml_dsa_65.json",
        jwt_vc_holder_ml_dsa_87 => "w3c_jwt_vc_holder_ml_dsa_87.json",
        sd_jwt_holder_es256 => "w3c_sd_jwt_holder_es256.json",
        sd_jwt_holder_es384 => "w3c_sd_jwt_holder_es384.json",
        sd_jwt_holder_es512 => "w3c_sd_jwt_holder_es512.json",
        sd_jwt_holder_ml_dsa_65 => "w3c_sd_jwt_holder_ml_dsa_65.json",
        sd_jwt_holder_ml_dsa_87 => "w3c_sd_jwt_holder_ml_dsa_87.json",
    }

    #[test]
    fn w3c_holder_rejects_a_tampered_ml_dsa_signature() {
        let (mut document, transcript, _) = w3c_fixture(include_str!("../../../test/presentation/pq/w3c_jwt_vc_holder_ml_dsa_65.json"));
        match &mut document.device_auth {
            DeviceAuth::DeviceSignature(signature) => signature.inner.signature[100] ^= 0x01,
            DeviceAuth::DeviceMac(_) => panic!("expected a DeviceSignature"),
        }
        assert!(w3c_device_authentication(&document, transcript).is_err());
    }

    #[test]
    fn w3c_holder_rejects_a_binding_key_of_another_algorithm() {
        // ES384 DeviceSignature, but the SD-JWT's cnf.jwk claims to be a P-256 key: the COSE alg no longer matches.
        let (mut document, transcript, _) = w3c_fixture(include_str!("../../../test/presentation/pq/w3c_sd_jwt_holder_es384.json"));
        let p256_jwk = serde_json::json!({"kty":"EC","crv":"P-256",
            "x":"f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU","y":"x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0"});
        let payload = serde_json::json!({"iss":"did:web:issuer.example.test","cnf":{"jwk":p256_jwk}});
        let jwt = format!("{}.{}.sig~", base64_url::encode(br#"{"alg":"ES256"}"#), base64_url::encode(payload.to_string().as_bytes()));
        document.jwt = jwt;
        assert!(w3c_device_authentication(&document, transcript).is_err());
    }

    /// BLE LDP VPs as the wallet signs them (vp-builder signLdpVP over wallet-core's rdfcHashData), with the challenge
    /// bound to a session: ecdsa-rdfc-2019 for ES256 / ES384, mldsa44/65-rdfc-2024 for ML-DSA-44 / 65.
    fn ldp_fixture() -> (serde_json::Value, SessionTranscript180135) {
        let fixture: serde_json::Value =
            serde_json::from_str(include_str!("../../../test/data_integrity/generated.json")).unwrap();
        let ble = fixture["holderBle"].clone();
        let transcript = cbor::from_slice(&hex::decode(ble["session_transcript"].as_str().unwrap()).unwrap()).unwrap();
        (ble, transcript)
    }

    fn ldp_document(ble: &serde_json::Value, ldp_vc: String) -> LdpVcDocument {
        LdpVcDocument {
            doc_type: ble["doc_type"].as_str().unwrap().to_string(),
            ldp_vc,
            errors: None,
            signed_issuer_metadata: None,
        }
    }

    #[test]
    fn ldp_holder_vp_verifies_for_every_wallet_ldp_key() {
        let (ble, transcript) = ldp_fixture();
        for case in ble["cases"].as_array().unwrap() {
            let document = ldp_document(&ble, case["ldp_vc"].as_str().unwrap().to_string());
            ldp_vc_device_authentication(&document, transcript.clone())
                .unwrap_or_else(|e| panic!("{}: {e:?}", case["alg"]));
        }
    }

    #[test]
    fn ldp_holder_vp_rejects_another_session_a_tampered_vp_or_another_holder() {
        let (ble, transcript) = ldp_fixture();
        let (_, _, other_transcript) =
            w3c_fixture(include_str!("../../../test/presentation/pq/w3c_jwt_vc_holder_es256.json"));
        for case in ble["cases"].as_array().unwrap() {
            let alg = case["alg"].as_str().unwrap();
            let vp: serde_json::Value = serde_json::from_str(case["ldp_vc"].as_str().unwrap()).unwrap();
            let check = |vp: &serde_json::Value, transcript: SessionTranscript180135| {
                ldp_vc_device_authentication(&ldp_document(&ble, vp.to_string()), transcript)
            };
            assert!(check(&vp, other_transcript.clone()).is_err(), "{alg}: another session");

            let mut tampered = vp.clone();
            tampered["verifiableCredential"][0]["credentialSubject"]["name"] = "Mallory".into();
            assert!(check(&tampered, transcript.clone()).is_err(), "{alg}: tampered VP");

            // The VP signer must be the credential subject.
            let mut other_subject = vp.clone();
            other_subject["verifiableCredential"][0]["credentialSubject"]["id"] = "did:jwk:eyJrdHkiOiJFQyJ9".into();
            assert!(check(&other_subject, transcript.clone()).is_err(), "{alg}: another subject");
        }
    }
}
