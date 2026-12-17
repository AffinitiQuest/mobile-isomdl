use der::Encode;
use x509_cert::Certificate;

use crate::cose::verifying_key::AnyVerifyingKey;

/// Check that the issuer certificate signed the subject certificate: ECDSA on P-256 / P-384 / P-521 (with the
/// certificate's SHA-256 / SHA-384 / SHA-512) or ML-DSA-44 / 65 / 87, chosen by the issuer key and the subject's
/// signatureAlgorithm, which must agree.
pub fn issuer_signed_subject(subject: &Certificate, issuer: &Certificate) -> bool {
    let issuer_public_key = match AnyVerifyingKey::from_certificate(issuer) {
        Ok(pk) => pk,
        Err(e) => {
            tracing::error!("failed to decode issuer public key: {e:?}");
            return false;
        }
    };

    let Some(signature) = subject.signature.as_bytes() else {
        tracing::error!("subject signature BIT STRING has unused bits");
        return false;
    };

    let tbs = match subject.tbs_certificate.to_der() {
        Ok(tbs) => tbs,
        Err(e) => {
            tracing::error!("failed to parse subject tbs: {e:?}");
            return false;
        }
    };

    match issuer_public_key.verify_x509_signature(&subject.signature_algorithm.oid, &tbs, signature)
    {
        Ok(true) => true,
        Ok(false) => {
            tracing::info!("subject certificate signature could not be validated");
            false
        }
        Err(e) => {
            tracing::info!("subject certificate signature could not be validated: {e}");
            false
        }
    }
}

#[cfg(test)]
mod test {
    use crate::definitions::x509::x5chain::CertificateWithDer;

    use super::issuer_signed_subject;

    #[test]
    pub fn correct_signature() {
        let target = include_bytes!("../../../../test/presentation/isomdl_iaca_signer.pem");
        let issuer = include_bytes!("../../../../test/presentation/isomdl_iaca_root_cert.pem");
        assert!(issuer_signed_subject(
            &CertificateWithDer::from_pem(target).unwrap().inner,
            &CertificateWithDer::from_pem(issuer).unwrap().inner,
        ))
    }

    #[test]
    pub fn incorrect_signature() {
        let issuer = include_bytes!("../../../../test/presentation/isomdl_iaca_signer.pem");
        let target = include_bytes!("../../../../test/presentation/isomdl_iaca_root_cert.pem");
        assert!(!issuer_signed_subject(
            &CertificateWithDer::from_pem(target).unwrap().inner,
            &CertificateWithDer::from_pem(issuer).unwrap().inner,
        ))
    }
}
