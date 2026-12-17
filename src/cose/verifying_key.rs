//! One public-key type for every signature algorithm a credential can use: ECDSA on P-256 / P-384 / P-521
//! (COSE ES256 / ES384 / ES512) and ML-DSA-44 / 65 / 87 (FIPS 204, COSE −48 / −49 / −50, RFC 9964).
//!
//! [AnyVerifyingKey] plugs into [crate::cose::sign1] verification (it implements [signature::Verifier] for
//! [RawSignature] and [SignatureAlgorithm]), so issuer and device authentication choose the algorithm from the key
//! instead of assuming P-256. It also verifies X.509 certificate signatures ([AnyVerifyingKey::verify_x509_signature]),
//! where ECDSA signatures are DER-encoded and the hash comes from the certificate's signature algorithm.
//!
//! ML-DSA is verified in "pure" mode with an empty context string, as both COSE (RFC 9964) and the X.509 profile
//! (RFC 9881) require.

use coset::iana;
use ecdsa::signature::hazmat::PrehashVerifier;
use ml_dsa::{EncodedSignature, EncodedVerifyingKey, MlDsa44, MlDsa65, MlDsa87, MlDsaParams};
use sha2::{Digest, Sha256, Sha384, Sha512};
use signature::Verifier;
use x509_cert::der::asn1::ObjectIdentifier;
use x509_cert::spki::SubjectPublicKeyInfoOwned;

use crate::cose::SignatureAlgorithm;
use crate::definitions::device_key::cose_key::{AkpAlgorithm, CoseKey, EC2Curve, EC2Y};

const ID_EC_PUBLIC_KEY: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.2.1");
const SECP256R1: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.3.1.7");
const SECP384R1: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.132.0.34");
const SECP521R1: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.132.0.35");
const ID_ML_DSA_44: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.3.17");
const ID_ML_DSA_65: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.3.18");
const ID_ML_DSA_87: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.3.19");
const ECDSA_WITH_SHA256: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.4.3.2");
const ECDSA_WITH_SHA384: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.4.3.3");
const ECDSA_WITH_SHA512: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.4.3.4");

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("unsupported public key algorithm {0}")]
    UnsupportedKeyAlgorithm(String),
    #[error("unsupported elliptic curve {0}")]
    UnsupportedCurve(String),
    #[error("unsupported COSE key: {0}")]
    UnsupportedCoseKey(&'static str),
    #[error("malformed public key: {0}")]
    MalformedKey(String),
    #[error("unsupported certificate signature algorithm {0}")]
    UnsupportedSignatureAlgorithm(String),
    #[error("certificate signature algorithm {sig_alg} does not match the {key} issuer key")]
    SignatureAlgorithmMismatch { sig_alg: String, key: &'static str },
    #[error("malformed JWS: {0}")]
    MalformedJws(String),
    #[error("JWS alg {alg} does not match the {key} key")]
    JwsAlgorithmMismatch { alg: String, key: &'static str },
    #[error("JWS signature is not valid")]
    JwsSignatureInvalid,
}

/// A public key for any supported signature algorithm. ML-DSA keys are boxed (1.3–2.6 KB).
#[derive(Clone)]
pub enum AnyVerifyingKey {
    P256(p256::ecdsa::VerifyingKey),
    P384(p384::ecdsa::VerifyingKey),
    P521(p521::ecdsa::VerifyingKey),
    MlDsa44(Box<ml_dsa::VerifyingKey<MlDsa44>>),
    MlDsa65(Box<ml_dsa::VerifyingKey<MlDsa65>>),
    MlDsa87(Box<ml_dsa::VerifyingKey<MlDsa87>>),
}

impl std::fmt::Debug for AnyVerifyingKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "AnyVerifyingKey({})", self.name())
    }
}

/// A signature as raw bytes: r‖s for ECDSA (COSE form), the encoded signature for ML-DSA. Parsed per algorithm when
/// it is verified, so one type serves every [AnyVerifyingKey].
#[derive(Debug, Clone)]
pub struct RawSignature(pub Vec<u8>);

impl TryFrom<&[u8]> for RawSignature {
    type Error = signature::Error;

    fn try_from(bytes: &[u8]) -> Result<Self, Self::Error> {
        Ok(RawSignature(bytes.to_vec()))
    }
}

fn decode_ml_dsa_key<P: MlDsaParams>(bytes: &[u8]) -> Result<Box<ml_dsa::VerifyingKey<P>>, Error> {
    let encoded = EncodedVerifyingKey::<P>::try_from(bytes).map_err(|_| {
        Error::MalformedKey(format!(
            "ML-DSA public key has the wrong length ({} bytes)",
            bytes.len()
        ))
    })?;
    Ok(Box::new(ml_dsa::VerifyingKey::<P>::decode(&encoded)))
}

/// Pure ML-DSA verification with an empty context (FIPS 204 ML-DSA.Verify, ctx = "").
fn verify_ml_dsa<P: MlDsaParams>(
    key: &ml_dsa::VerifyingKey<P>,
    message: &[u8],
    signature: &[u8],
) -> Result<(), signature::Error> {
    let encoded =
        EncodedSignature::<P>::try_from(signature).map_err(|_| signature::Error::new())?;
    let signature = ml_dsa::Signature::<P>::decode(&encoded).ok_or_else(signature::Error::new)?;
    if key.verify_with_context(message, &[], &signature) {
        Ok(())
    } else {
        Err(signature::Error::new())
    }
}

impl AnyVerifyingKey {
    /// A short name of the key type, for error messages.
    pub fn name(&self) -> &'static str {
        match self {
            AnyVerifyingKey::P256(_) => "P-256",
            AnyVerifyingKey::P384(_) => "P-384",
            AnyVerifyingKey::P521(_) => "P-521",
            AnyVerifyingKey::MlDsa44(_) => "ML-DSA-44",
            AnyVerifyingKey::MlDsa65(_) => "ML-DSA-65",
            AnyVerifyingKey::MlDsa87(_) => "ML-DSA-87",
        }
    }

    /// The key of a COSE_Key: EC2 P-256 / P-384 / P-521 (uncompressed or compressed point) or AKP ML-DSA.
    pub fn from_cose_key(key: &CoseKey) -> Result<Self, Error> {
        match key {
            CoseKey::EC2 { crv, x, y } => {
                let mut sec1 = Vec::with_capacity(1 + 2 * x.len());
                match y {
                    EC2Y::Value(y) => {
                        sec1.push(0x04);
                        sec1.extend_from_slice(x);
                        sec1.extend_from_slice(y);
                    }
                    EC2Y::SignBit(odd) => {
                        sec1.push(if *odd { 0x03 } else { 0x02 });
                        sec1.extend_from_slice(x);
                    }
                }
                Self::from_sec1(crv, &sec1)
            }
            CoseKey::AKP { alg, pub_key } => Ok(match alg {
                AkpAlgorithm::MlDsa44 => AnyVerifyingKey::MlDsa44(decode_ml_dsa_key(pub_key)?),
                AkpAlgorithm::MlDsa65 => AnyVerifyingKey::MlDsa65(decode_ml_dsa_key(pub_key)?),
                AkpAlgorithm::MlDsa87 => AnyVerifyingKey::MlDsa87(decode_ml_dsa_key(pub_key)?),
            }),
            CoseKey::OKP { .. } => Err(Error::UnsupportedCoseKey(
                "OKP keys are not supported for mdoc signatures",
            )),
        }
    }

    fn from_sec1(crv: &EC2Curve, sec1: &[u8]) -> Result<Self, Error> {
        let malformed = |e: ecdsa::Error| Error::MalformedKey(e.to_string());
        Ok(match crv {
            EC2Curve::P256 => AnyVerifyingKey::P256(
                p256::ecdsa::VerifyingKey::from_sec1_bytes(sec1).map_err(malformed)?,
            ),
            EC2Curve::P384 => AnyVerifyingKey::P384(
                p384::ecdsa::VerifyingKey::from_sec1_bytes(sec1).map_err(malformed)?,
            ),
            EC2Curve::P521 => AnyVerifyingKey::P521(
                p521::ecdsa::VerifyingKey::from_sec1_bytes(sec1).map_err(malformed)?,
            ),
            EC2Curve::P256K => return Err(Error::UnsupportedCurve("secp256k1".into())),
        })
    }

    /// The key of an X.509 SubjectPublicKeyInfo: id-ecPublicKey on P-256 / P-384 / P-521, or id-ml-dsa-44 / 65 / 87.
    pub fn from_spki(spki: &SubjectPublicKeyInfoOwned) -> Result<Self, Error> {
        let key_bytes = spki
            .subject_public_key
            .as_bytes()
            .ok_or_else(|| Error::MalformedKey("public key BIT STRING has unused bits".into()))?;
        let oid = spki.algorithm.oid;
        if oid == ID_EC_PUBLIC_KEY {
            let curve = spki
                .algorithm
                .parameters
                .as_ref()
                .ok_or_else(|| Error::MalformedKey("EC public key without a named curve".into()))?
                .decode_as::<ObjectIdentifier>()
                .map_err(|e| Error::MalformedKey(e.to_string()))?;
            let crv = match curve {
                c if c == SECP256R1 => EC2Curve::P256,
                c if c == SECP384R1 => EC2Curve::P384,
                c if c == SECP521R1 => EC2Curve::P521,
                other => return Err(Error::UnsupportedCurve(other.to_string())),
            };
            return Self::from_sec1(&crv, key_bytes);
        }
        Ok(match oid {
            o if o == ID_ML_DSA_44 => AnyVerifyingKey::MlDsa44(decode_ml_dsa_key(key_bytes)?),
            o if o == ID_ML_DSA_65 => AnyVerifyingKey::MlDsa65(decode_ml_dsa_key(key_bytes)?),
            o if o == ID_ML_DSA_87 => AnyVerifyingKey::MlDsa87(decode_ml_dsa_key(key_bytes)?),
            other => return Err(Error::UnsupportedKeyAlgorithm(other.to_string())),
        })
    }

    /// The key of a JSON Web Key: `kty` EC with `crv` P-256 / P-384 / P-521 (`x`, `y`), or `kty` AKP with `alg`
    /// ML-DSA-44 / 65 / 87 (`pub`, RFC 9964). Private members are ignored. A present `alg` must match the key.
    pub fn from_jwk(jwk: &serde_json::Value) -> Result<Self, Error> {
        let field = |name: &str| jwk.get(name).and_then(|v| v.as_str());
        let bytes = |name: &str| -> Result<Vec<u8>, Error> {
            let value = field(name).ok_or_else(|| Error::MalformedKey(format!("JWK is missing '{name}'")))?;
            base64_url::decode(value).map_err(|e| Error::MalformedKey(format!("JWK '{name}' is not base64url: {e}")))
        };
        let key = match field("kty") {
            Some("EC") => {
                let crv = match field("crv") {
                    Some("P-256") => EC2Curve::P256,
                    Some("P-384") => EC2Curve::P384,
                    Some("P-521") => EC2Curve::P521,
                    other => return Err(Error::UnsupportedCurve(other.unwrap_or("(none)").to_string())),
                };
                let mut sec1 = vec![0x04];
                sec1.extend(bytes("x")?);
                sec1.extend(bytes("y")?);
                Self::from_sec1(&crv, &sec1)?
            }
            Some("AKP") => match field("alg") {
                Some("ML-DSA-44") => AnyVerifyingKey::MlDsa44(decode_ml_dsa_key(&bytes("pub")?)?),
                Some("ML-DSA-65") => AnyVerifyingKey::MlDsa65(decode_ml_dsa_key(&bytes("pub")?)?),
                Some("ML-DSA-87") => AnyVerifyingKey::MlDsa87(decode_ml_dsa_key(&bytes("pub")?)?),
                other => return Err(Error::UnsupportedKeyAlgorithm(format!("AKP {}", other.unwrap_or("(no alg)")))),
            },
            other => return Err(Error::UnsupportedKeyAlgorithm(format!("JWK kty {}", other.unwrap_or("(none)")))),
        };
        if let Some(alg) = field("alg") {
            if alg != key.jose_alg() {
                return Err(Error::JwsAlgorithmMismatch { alg: alg.to_string(), key: key.name() });
            }
        }
        Ok(key)
    }

    /// The key of a Multikey `publicKeyMultibase` (W3C Controlled Identifiers): multibase base58btc (`z`) or
    /// base64url (`u`) of a multicodec-prefixed key. See [Self::from_multikey_bytes].
    pub fn from_multikey(public_key_multibase: &str) -> Result<Self, Error> {
        let bytes = if let Some(b58) = public_key_multibase.strip_prefix('z') {
            bs58::decode(b58)
                .into_vec()
                .map_err(|e| Error::MalformedKey(format!("publicKeyMultibase is not base58btc: {e}")))?
        } else if let Some(b64) = public_key_multibase.strip_prefix('u') {
            base64_url::decode(b64)
                .map_err(|e| Error::MalformedKey(format!("publicKeyMultibase is not base64url: {e}")))?
        } else {
            return Err(Error::MalformedKey(
                "publicKeyMultibase must be multibase base58btc (z) or base64url (u)".into(),
            ));
        };
        Self::from_multikey_bytes(&bytes)
    }

    /// The key of multicodec-prefixed Multikey bytes: p256-pub / p384-pub / p521-pub (0x1200 / 0x1201 / 0x1202, SEC1
    /// compressed or uncompressed point) or mldsa-44-pub / 65-pub / 87-pub (0x1210 / 0x1211 / 0x1212, raw key). The
    /// multicodec is an unsigned varint, so these two-byte headers are [0x80..0x82, 0x24] and [0x90..0x92, 0x24].
    pub fn from_multikey_bytes(bytes: &[u8]) -> Result<Self, Error> {
        let (header, key) = bytes.split_at_checked(2).ok_or_else(|| Error::MalformedKey("Multikey is too short".into()))?;
        Ok(match header {
            [0x80, 0x24] => Self::from_sec1(&EC2Curve::P256, key)?,
            [0x81, 0x24] => Self::from_sec1(&EC2Curve::P384, key)?,
            [0x82, 0x24] => Self::from_sec1(&EC2Curve::P521, key)?,
            [0x90, 0x24] => AnyVerifyingKey::MlDsa44(decode_ml_dsa_key(key)?),
            [0x91, 0x24] => AnyVerifyingKey::MlDsa65(decode_ml_dsa_key(key)?),
            [0x92, 0x24] => AnyVerifyingKey::MlDsa87(decode_ml_dsa_key(key)?),
            other => {
                return Err(Error::UnsupportedKeyAlgorithm(format!(
                    "Multikey multicodec header {}",
                    hex::encode(other)
                )))
            }
        })
    }

    /// The JOSE `alg` this key verifies: ES256 / ES384 / ES512 (each curve pairs with one hash) or ML-DSA-44 / 65 / 87.
    pub fn jose_alg(&self) -> &'static str {
        match self {
            AnyVerifyingKey::P256(_) => "ES256",
            AnyVerifyingKey::P384(_) => "ES384",
            AnyVerifyingKey::P521(_) => "ES512",
            AnyVerifyingKey::MlDsa44(_) => "ML-DSA-44",
            AnyVerifyingKey::MlDsa65(_) => "ML-DSA-65",
            AnyVerifyingKey::MlDsa87(_) => "ML-DSA-87",
        }
    }

    /// Verify a compact JWS (`header.payload.signature`) with this key and return its decoded JSON payload.
    ///
    /// The header `alg` must be this key's algorithm ([Self::jose_alg]); `none` and every other algorithm are
    /// rejected. ECDSA signatures are the JOSE raw r‖s form, hashed with the curve's hash; ML-DSA signs the signing
    /// input itself. For an SD-JWT, pass only the issuer-signed JWT (before the first `~`).
    pub fn verify_compact_jws(&self, jws: &str) -> Result<serde_json::Value, Error> {
        let mut parts = jws.split('.');
        let (Some(header_b64), Some(payload_b64), Some(signature_b64), None) = (parts.next(), parts.next(), parts.next(), parts.next()) else {
            return Err(Error::MalformedJws("expected header.payload.signature".into()));
        };
        let decode = |part: &str, what: &str| {
            base64_url::decode(part).map_err(|e| Error::MalformedJws(format!("{what} is not base64url: {e}")))
        };
        let header: serde_json::Value = serde_json::from_slice(&decode(header_b64, "header")?)
            .map_err(|e| Error::MalformedJws(format!("header is not JSON: {e}")))?;
        let alg = header.get("alg").and_then(|v| v.as_str()).ok_or_else(|| Error::MalformedJws("header has no alg".into()))?;
        if alg != self.jose_alg() {
            return Err(Error::JwsAlgorithmMismatch { alg: alg.to_string(), key: self.name() });
        }
        let signing_input = &jws[..header_b64.len() + 1 + payload_b64.len()];
        self.verify(signing_input.as_bytes(), &RawSignature(decode(signature_b64, "signature")?))
            .map_err(|_| Error::JwsSignatureInvalid)?;
        serde_json::from_slice(&decode(payload_b64, "payload")?).map_err(|e| Error::MalformedJws(format!("payload is not JSON: {e}")))
    }

    /// The public key of an X.509 certificate.
    pub fn from_certificate(certificate: &x509_cert::Certificate) -> Result<Self, Error> {
        Self::from_spki(&certificate.tbs_certificate.subject_public_key_info)
    }

    /// Verify an X.509 certificate signature made with this (issuer) key: `tbs` is the DER of the signed
    /// TBSCertificate, `sig_alg` the certificate's signatureAlgorithm and `signature` the signatureValue bytes.
    ///
    /// ECDSA: DER-encoded signature, hashed with the algorithm's hash (which X.509 allows to differ from the curve's).
    /// ML-DSA: the algorithm must be this key's parameter set.
    pub fn verify_x509_signature(
        &self,
        sig_alg: &ObjectIdentifier,
        tbs: &[u8],
        signature: &[u8],
    ) -> Result<bool, Error> {
        let ecdsa_digest = |sig_alg: &ObjectIdentifier| -> Option<Vec<u8>> {
            match sig_alg {
                a if *a == ECDSA_WITH_SHA256 => Some(Sha256::digest(tbs).to_vec()),
                a if *a == ECDSA_WITH_SHA384 => Some(Sha384::digest(tbs).to_vec()),
                a if *a == ECDSA_WITH_SHA512 => Some(Sha512::digest(tbs).to_vec()),
                _ => None,
            }
        };
        let mismatch = || Error::SignatureAlgorithmMismatch {
            sig_alg: sig_alg.to_string(),
            key: self.name(),
        };
        let unsupported = || Error::UnsupportedSignatureAlgorithm(sig_alg.to_string());
        Ok(match self {
            AnyVerifyingKey::P256(key) => {
                let digest = ecdsa_digest(sig_alg).ok_or_else(|| {
                    if is_ml_dsa_alg(sig_alg) {
                        mismatch()
                    } else {
                        unsupported()
                    }
                })?;
                p256::ecdsa::Signature::from_der(signature)
                    .is_ok_and(|s| key.verify_prehash(&digest, &s).is_ok())
            }
            AnyVerifyingKey::P384(key) => {
                let digest = ecdsa_digest(sig_alg).ok_or_else(|| {
                    if is_ml_dsa_alg(sig_alg) {
                        mismatch()
                    } else {
                        unsupported()
                    }
                })?;
                p384::ecdsa::Signature::from_der(signature)
                    .is_ok_and(|s| key.verify_prehash(&digest, &s).is_ok())
            }
            AnyVerifyingKey::P521(key) => {
                let digest = ecdsa_digest(sig_alg).ok_or_else(|| {
                    if is_ml_dsa_alg(sig_alg) {
                        mismatch()
                    } else {
                        unsupported()
                    }
                })?;
                p521::ecdsa::Signature::from_der(signature)
                    .is_ok_and(|s| key.verify_prehash(&digest, &s).is_ok())
            }
            AnyVerifyingKey::MlDsa44(key) => {
                if *sig_alg != ID_ML_DSA_44 {
                    return Err(mismatch());
                }
                verify_ml_dsa(key, tbs, signature).is_ok()
            }
            AnyVerifyingKey::MlDsa65(key) => {
                if *sig_alg != ID_ML_DSA_65 {
                    return Err(mismatch());
                }
                verify_ml_dsa(key, tbs, signature).is_ok()
            }
            AnyVerifyingKey::MlDsa87(key) => {
                if *sig_alg != ID_ML_DSA_87 {
                    return Err(mismatch());
                }
                verify_ml_dsa(key, tbs, signature).is_ok()
            }
        })
    }
}

fn is_ml_dsa_alg(oid: &ObjectIdentifier) -> bool {
    *oid == ID_ML_DSA_44 || *oid == ID_ML_DSA_65 || *oid == ID_ML_DSA_87
}

/// COSE verification: ECDSA signatures are raw r‖s and hashed with the curve's hash (ES256 → SHA-256, ES384 →
/// SHA-384, ES512 → SHA-512); ML-DSA signs the message itself.
impl Verifier<RawSignature> for AnyVerifyingKey {
    fn verify(&self, message: &[u8], signature: &RawSignature) -> Result<(), signature::Error> {
        let bytes = signature.0.as_slice();
        match self {
            AnyVerifyingKey::P256(key) => {
                key.verify(message, &p256::ecdsa::Signature::from_slice(bytes)?)
            }
            AnyVerifyingKey::P384(key) => {
                key.verify(message, &p384::ecdsa::Signature::from_slice(bytes)?)
            }
            AnyVerifyingKey::P521(key) => {
                key.verify(message, &p521::ecdsa::Signature::from_slice(bytes)?)
            }
            AnyVerifyingKey::MlDsa44(key) => verify_ml_dsa(key, message, bytes),
            AnyVerifyingKey::MlDsa65(key) => verify_ml_dsa(key, message, bytes),
            AnyVerifyingKey::MlDsa87(key) => verify_ml_dsa(key, message, bytes),
        }
    }
}

/// The COSE algorithm this key verifies. [crate::cose::sign1] rejects a COSE_Sign1 whose protected `alg` differs.
impl SignatureAlgorithm for AnyVerifyingKey {
    fn algorithm(&self) -> iana::Algorithm {
        match self {
            AnyVerifyingKey::P256(_) => iana::Algorithm::ES256,
            AnyVerifyingKey::P384(_) => iana::Algorithm::ES384,
            AnyVerifyingKey::P521(_) => iana::Algorithm::ES512,
            AnyVerifyingKey::MlDsa44(_) => iana::Algorithm::ML_DSA_44,
            AnyVerifyingKey::MlDsa65(_) => iana::Algorithm::ML_DSA_65,
            AnyVerifyingKey::MlDsa87(_) => iana::Algorithm::ML_DSA_87,
        }
    }
}
