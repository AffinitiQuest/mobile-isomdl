use super::*;

/// A "diamond" (two paths from one blank node to another) whose canonical labels differ between SHA-256 and SHA-384.
fn diamond() -> Value {
    serde_json::json!({
        "@context": {"@vocab": "http://example.org/vocab#"},
        "p": [{"q": {"@id": "_:d"}}, {"r": {"@id": "_:d"}}]
    })
}

/// With SHA-256 the copied canonicalizer must reproduce ssi's exactly.
#[test]
fn rdfc_sha256_matches_ssi() {
    let document = diamond();
    let ours = block_on(canonicalize(&document, DiHash::Sha256, None)).unwrap().unwrap();
    let quads = block_on(to_lexical_quads(&document)).unwrap().unwrap();
    let ssi = ssi_rdf::IntoNQuads::into_nquads_lines(ssi_rdf::urdna2015::normalize(
        quads.iter().map(|q| q.as_lexical_quad_ref()),
    ));
    assert_eq!(ours, ssi);
}

/// Expected output from rdf-canonize 4 (RDFC-1.0, `messageDigestAlgorithm` sha256 / sha384), the canonicalizer the
/// wallet and realtime use.
#[test]
fn rdfc_matches_rdf_canonize_for_both_hashes() {
    let document = diamond();
    let sha256 = "_:c14n0 <http://example.org/vocab#r> _:c14n3 .\n\
                  _:c14n1 <http://example.org/vocab#p> _:c14n0 .\n\
                  _:c14n1 <http://example.org/vocab#p> _:c14n2 .\n\
                  _:c14n2 <http://example.org/vocab#q> _:c14n3 .\n";
    let sha384 = "_:c14n0 <http://example.org/vocab#q> _:c14n2 .\n\
                  _:c14n1 <http://example.org/vocab#p> _:c14n0 .\n\
                  _:c14n1 <http://example.org/vocab#p> _:c14n3 .\n\
                  _:c14n3 <http://example.org/vocab#r> _:c14n2 .\n";
    assert_eq!(block_on(canonicalize(&document, DiHash::Sha256, None)).unwrap().unwrap().concat(), sha256);
    assert_eq!(block_on(canonicalize(&document, DiHash::Sha384, None)).unwrap().unwrap().concat(), sha384);
}

/// Fixtures from scratch generation (see `test/data_integrity/README.md`): ecdsa-sd-2023 from the AQ fork realtime
/// issues with, RDFC proofs over wallet-core's own `rdfcHashData`.
fn generated() -> Value {
    serde_json::from_str(include_str!("../../test/data_integrity/generated.json")).unwrap()
}

fn visa() -> Value {
    serde_json::from_str(include_str!("../../test/data_integrity/visa_sd2023_p256.json")).unwrap()
}

fn vm_key(case: &Value) -> AnyVerifyingKey {
    key_from_verification_method(&case["verificationMethod"]).unwrap()
}

fn sd2023(credential: &Value, key: &AnyVerifyingKey) -> Result<(), Error> {
    block_on(verify_ecdsa_sd_2023(credential, key)).unwrap()
}

fn rdfc(document: &Value, key: &AnyVerifyingKey, purpose: &str) -> Result<String, Error> {
    block_on(verify_rdfc_proof(document, key, purpose)).unwrap()
}

#[test]
fn sd2023_real_multi_claim_visa_verifies() {
    let case = visa();
    sd2023(&case["credential"], &vm_key(&case)).unwrap();
}

#[test]
fn sd2023_rejects_a_changed_disclosed_claim_or_mandatory_value() {
    let case = visa();
    let key = vm_key(&case);
    let mut claim = case["credential"].clone();
    claim["credentialSubject"]["passportNo"] = "X0000000".into();
    assert!(matches!(sd2023(&claim, &key), Err(Error::SignatureInvalid(_))), "{:?}", sd2023(&claim, &key));
    let mut mandatory = case["credential"].clone();
    mandatory["validUntil"] = "2099-01-01T00:00:00Z".into();
    assert!(matches!(sd2023(&mandatory, &key), Err(Error::SignatureInvalid(_))));
}

#[test]
fn sd2023_p256_and_p384_with_a_label_map_verify() {
    for case in generated()["sd2023"].as_array().unwrap() {
        let key = vm_key(case);
        let proof_value = case["credential"]["proof"]["proofValue"].as_str().unwrap();
        let derived = parse_derived_proof(proof_value).unwrap();
        assert!(!derived.label_map.is_empty(), "{}: the nested address must give a label map", case["curve"]);
        sd2023(&case["credential"], &key).unwrap_or_else(|e| panic!("{}: {e}", case["curve"]));

        let mut tampered = case["credential"].clone();
        tampered["credentialSubject"]["address"]["locality"] = "Toronto".into();
        assert!(matches!(sd2023(&tampered, &key), Err(Error::SignatureInvalid(_))), "{}", case["curve"]);
    }
}

#[test]
fn sd2023_rejects_an_issuer_key_of_another_curve() {
    let cases = generated();
    let p256_key = vm_key(&cases["sd2023"][0]);
    assert!(sd2023(&cases["sd2023"][1]["credential"], &p256_key).is_err());
    let ml_dsa_key = vm_key(&cases["issuerRdfc"][0]);
    assert!(matches!(sd2023(&cases["sd2023"][0]["credential"], &ml_dsa_key), Err(Error::KeyMismatch { .. })));
}

#[test]
fn ml_dsa_issuer_proofs_verify() {
    let cases = generated();
    for case in cases["issuerRdfc"].as_array().unwrap() {
        let key = vm_key(case);
        assert_eq!(rdfc(&case["credential"], &key, "assertionMethod").unwrap(), case["cryptosuite"].as_str().unwrap());

        let mut tampered = case["credential"].clone();
        tampered["credentialSubject"]["name"] = "Emilie Tremblay".into();
        assert!(matches!(rdfc(&tampered, &key, "assertionMethod"), Err(Error::SignatureInvalid(_))));
        assert!(matches!(rdfc(&case["credential"], &key, "authentication"), Err(Error::ProofPurpose { .. })));
    }
    // mldsa65-rdfc-2024 with the ML-DSA-44 key
    let key44 = vm_key(&cases["issuerRdfc"][0]);
    assert!(matches!(rdfc(&cases["issuerRdfc"][1]["credential"], &key44, "assertionMethod"), Err(Error::KeyMismatch { .. })));
}

#[test]
fn holder_vps_verify_for_every_wallet_ldp_key() {
    for case in generated()["holderVp"].as_array().unwrap() {
        let alg = case["alg"].as_str().unwrap();
        let key = AnyVerifyingKey::from_jwk(&case["holderJwk"]).unwrap();
        rdfc(&case["vp"], &key, "authentication").unwrap_or_else(|e| panic!("{alg}: {e}"));

        let mut tampered = case["vp"].clone();
        tampered["proof"]["challenge"] = "00".into();
        assert!(matches!(rdfc(&tampered, &key, "authentication"), Err(Error::SignatureInvalid(_))), "{alg}");
        let mut tampered = case["vp"].clone();
        tampered["verifiableCredential"][0]["credentialSubject"]["name"] = "Mallory".into();
        assert!(matches!(rdfc(&tampered, &key, "authentication"), Err(Error::SignatureInvalid(_))), "{alg}");
    }
}

#[test]
fn multikey_headers() {
    let cases = generated();
    assert_eq!(vm_key(&cases["sd2023"][0]).name(), "P-256");
    assert_eq!(vm_key(&cases["sd2023"][1]).name(), "P-384");
    assert_eq!(vm_key(&cases["issuerRdfc"][0]).name(), "ML-DSA-44"); // base58btc
    assert_eq!(vm_key(&cases["issuerRdfc"][1]).name(), "ML-DSA-65"); // base64url
    assert!(AnyVerifyingKey::from_multikey("zQ3s").is_err());
}

#[test]
fn label_map_replaces_canonical_labels() {
    let labels: HashMap<String, String> =
        [("c14n0", "uAAA"), ("c14n1", "uBBB"), ("c14n2", "uCCC"), ("c14n3", "uDDD")]
            .into_iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect();
    let lines = block_on(canonicalize(&diamond(), DiHash::Sha256, Some(&labels))).unwrap().unwrap();
    assert_eq!(
        lines.concat(),
        "_:uAAA <http://example.org/vocab#r> _:uDDD .\n\
         _:uBBB <http://example.org/vocab#p> _:uAAA .\n\
         _:uBBB <http://example.org/vocab#p> _:uCCC .\n\
         _:uCCC <http://example.org/vocab#q> _:uDDD .\n"
    );
    let missing: HashMap<String, String> = HashMap::new();
    assert!(block_on(canonicalize(&diamond(), DiHash::Sha256, Some(&missing))).unwrap().is_err());
}
