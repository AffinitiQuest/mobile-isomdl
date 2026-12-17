# Data Integrity fixtures

Used by `src/data_integrity/tests.rs`, the LDP holder tests in `src/presentation/authentication/mdoc.rs`, and
mobile-sdk-rs `tests/res/ldp_vc/issuer_proof_cases.json`.

- `visa_sd2023_p256.json`: a real realtime-issued `TemporaryResidentVisa` (ecdsa-sd-2023, P-256) as the wallet
  presented it over BLE, with the issuer's verification method. It has 10 filtered signatures and was the case
  the old fixed-offset parser rejected.
- `generated.json`: output of `gen.mjs`:
  - `sd2023`: ecdsa-sd-2023 derived credentials on P-256 and P-384, from the AQ fork
    `@aq/ecdsa-sd-2023-cryptosuite@3.5.0-aq.1`. A nested address gives them a label map.
  - `issuerRdfc`: issuer proofs for mldsa44-rdfc-2024 (base58btc Multikey) and mldsa65-rdfc-2024 (base64url
    Multikey).
  - `holderVp`: holder VPs built the way wallet-core `signLdpVP` builds them: ecdsa-rdfc-2019 (ES256, ES384) and
    mldsa44/65-rdfc-2024.
  - `holderBle`: the same holder VPs, with the challenge bound to a BLE session transcript
    (`w3c_jwt_vc_holder_es256.json`).

## Regenerating

`gen.mjs` needs Node ≥ 24.7, which has ML-DSA in node:crypto and TypeScript type stripping. It imports
wallet-core's `src/utils/data-integrity.ts` directly. It also needs a `node_modules` holding realtime's
packages, with `@digitalbazaar/ecdsa-sd-2023-cryptosuite` replaced by the AQ fork.

    node gen.mjs <realtime>/wallet-core/src/utils/data-integrity.ts generated.json \
      <session_transcript hex from ../presentation/pq/w3c_jwt_vc_holder_es256.json>

JSON-LD contexts are fetched over the network. Keys are random, so every run produces new values.
