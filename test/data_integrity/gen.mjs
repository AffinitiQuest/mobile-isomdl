// Generates Data Integrity fixtures for mobile-isomdl's data_integrity tests:
//  - ecdsa-sd-2023 derived credentials on P-256 and P-384, from the AQ fork realtime issues with;
//  - mldsa44/65-rdfc-2024 issuer proofs and ecdsa-rdfc-2019 / mldsa*-rdfc-2024 holder VPs over wallet-core's own
//    rdfcHashData (utils/data-integrity.ts, loaded through Node's type stripping), signed with node:crypto.
// Usage: node gen.mjs <wallet-core data-integrity.ts> <output.json>
import { writeFileSync } from 'node:fs';
import { generateKeyPairSync, sign as nodeSign } from 'node:crypto';
import jsigs from 'jsonld-signatures';
import jsonld from 'jsonld';
import * as base58 from 'base58-universal';
import { DataIntegrityProof } from '@digitalbazaar/data-integrity';
import * as EcdsaMultikey from '@digitalbazaar/ecdsa-multikey';
import { createSignCryptosuite, createDiscloseCryptosuite } from '@digitalbazaar/ecdsa-sd-2023-cryptosuite';

const [, , dataIntegrityTs, outPath] = process.argv;
const { rdfcHashData } = await import(dataIntegrityTs);

const nodeLoader = jsonld.documentLoaders.node();
const cache = new Map();
const documentLoader = async (url) => {
  if (!cache.has(url)) cache.set(url, await nodeLoader(url));
  return cache.get(url);
};

const ISSUER = 'did:web:issuer.example';
const CREATED = '2026-12-17T12:00:00Z';
const didJwk = (jwk) => 'did:jwk:' + Buffer.from(JSON.stringify(jwk)).toString('base64url');

function holderKey(alg) {
  const { publicKey, privateKey } =
    alg === 'ES256' ? generateKeyPairSync('ec', { namedCurve: 'P-256' })
    : alg === 'ES384' ? generateKeyPairSync('ec', { namedCurve: 'P-384' })
    : generateKeyPairSync(alg.toLowerCase());
  const jwk = publicKey.export({ format: 'jwk' });
  return { jwk, privateKey, did: didJwk(jwk) };
}

function credential(subjectDid, n) {
  return {
    '@context': [
      'https://www.w3.org/ns/credentials/v2',
      {
        TemporaryResidentVisa: 'https://w3id.org/aq/credential/v1/TemporaryResidentVisa',
        name: 'https://schema.org/name',
        nationality: 'https://w3id.org/aq/credential/v1/nationality',
        address: 'https://schema.org/address',
        locality: 'https://schema.org/addressLocality',
        country: 'https://schema.org/addressCountry'
      }
    ],
    id: `urn:uuid:7d8e7eb9-f8b1-47db-ac72-26907a24350${n}`,
    type: ['VerifiableCredential', 'TemporaryResidentVisa'],
    issuer: ISSUER,
    validFrom: '2026-12-17T00:00:00Z',
    // non-ASCII values (UTF-8 in N-Quads) and a nested object without an id (a blank node, so a label map)
    credentialSubject: { id: subjectDid, name: 'Émilie Tremblay', nationality: 'CAN', address: { locality: 'Montréal', country: 'CA' } }
  };
}

const holder = holderKey('ES256');
const out = { sd2023: [], issuerRdfc: [], holderVp: [] };

// ── ecdsa-sd-2023, P-256 and P-384 ──
for (const [i, curve] of ['P-256', 'P-384'].entries()) {
  const keyPair = await EcdsaMultikey.generate({ curve, id: `${ISSUER}#key-${curve}`, controller: ISSUER });
  const base = await jsigs.sign(credential(holder.did, i), {
    suite: new DataIntegrityProof({ signer: keyPair.signer(), cryptosuite: createSignCryptosuite({ mandatoryPointers: ['/issuer', '/validFrom'] }) }),
    purpose: new jsigs.purposes.AssertionProofPurpose(),
    documentLoader
  });
  const derived = await jsigs.derive(base, {
    suite: new DataIntegrityProof({ cryptosuite: createDiscloseCryptosuite({ selectivePointers: ['/credentialSubject/name', '/credentialSubject/address/locality'] }) }),
    purpose: new jsigs.purposes.AssertionProofPurpose(),
    documentLoader
  });
  const { publicKeyMultibase } = await keyPair.export({ publicKey: true, includeContext: false });
  out.sd2023.push({ curve, verificationMethod: { id: keyPair.id, type: 'Multikey', controller: ISSUER, publicKeyMultibase }, credential: derived });
}

// ── mldsa44/65-rdfc-2024 issuer proofs (Multikey base58btc for 44, base64url for 65) ──
const ML_DSA_HEADERS = { 'ML-DSA-44': [0x90, 0x24], 'ML-DSA-65': [0x91, 0x24] };
for (const [i, [alg, cryptosuite, hash]] of [['ML-DSA-44', 'mldsa44-rdfc-2024', 'sha256'], ['ML-DSA-65', 'mldsa65-rdfc-2024', 'sha384']].entries()) {
  const { publicKey, privateKey } = generateKeyPairSync(alg.toLowerCase());
  const multikey = Buffer.concat([Buffer.from(ML_DSA_HEADERS[alg]), Buffer.from(publicKey.export({ format: 'jwk' }).pub, 'base64url')]);
  const publicKeyMultibase = alg === 'ML-DSA-44' ? 'z' + base58.encode(multikey) : 'u' + multikey.toString('base64url');
  const document = credential(holder.did, 2 + i);
  const proofOptions = { type: 'DataIntegrityProof', cryptosuite, created: CREATED, verificationMethod: `${ISSUER}#key-${alg}`, proofPurpose: 'assertionMethod' };
  const signature = nodeSign(null, await rdfcHashData(document, proofOptions, hash, documentLoader), privateKey);
  out.issuerRdfc.push({
    cryptosuite,
    verificationMethod: { id: proofOptions.verificationMethod, type: 'Multikey', controller: ISSUER, publicKeyMultibase },
    credential: { ...document, proof: { ...proofOptions, proofValue: 'u' + signature.toString('base64url') } }
  });
}

// ── holder VPs as vp-builder.service.ts signLdpVP builds them ──
const SUITES = { ES256: ['ecdsa-rdfc-2019', 'sha256'], ES384: ['ecdsa-rdfc-2019', 'sha384'], 'ML-DSA-44': ['mldsa44-rdfc-2024', 'sha256'], 'ML-DSA-65': ['mldsa65-rdfc-2024', 'sha384'] };
for (const alg of Object.keys(SUITES)) {
  const [cryptosuite, hash] = SUITES[alg];
  const key = alg === 'ES256' ? holder : holderKey(alg);
  const vpDocument = {
    '@context': ['https://www.w3.org/ns/credentials/v2'],
    type: ['VerifiablePresentation'],
    holder: key.did,
    verifiableCredential: [out.sd2023[0].credential]
  };
  const proofConfig = {
    '@context': vpDocument['@context'],
    type: 'DataIntegrityProof',
    cryptosuite,
    created: CREATED,
    verificationMethod: `${key.did}#0`,
    proofPurpose: 'authentication',
    challenge: 'd818590102847444657669636541757468656e7469636174696f6e'
  };
  const hashData = await rdfcHashData(vpDocument, proofConfig, hash, documentLoader);
  const proofValue = alg.startsWith('ES')
    ? 'z' + base58.encode(nodeSign(hash, hashData, { key: key.privateKey, dsaEncoding: 'ieee-p1363' }))
    : 'u' + nodeSign(null, hashData, key.privateKey).toString('base64url');
  out.holderVp.push({ alg, holderJwk: key.jwk, vp: { ...vpDocument, proof: { ...proofConfig, proofValue } } });
}

// ── BLE holder VPs bound to a session (ProximityPresentationService): challenge = hex(Tag24(DeviceAuthentication)),
//    DeviceAuthentication = ["DeviceAuthentication", SessionTranscript, docType, Tag24(bstr(a0))] ──
const transcriptHex = process.argv[4];
const DOC_TYPE = 'TemporaryResidentVisa';
const cborHead = (major, n) =>
  n < 24 ? Buffer.from([(major << 5) | n])
  : n < 256 ? Buffer.from([(major << 5) | 24, n])
  : Buffer.from([(major << 5) | 25, n >> 8, n & 0xff]);
const cborText = (s) => Buffer.concat([cborHead(3, Buffer.byteLength(s)), Buffer.from(s)]);
const deviceAuthentication = Buffer.concat([
  Buffer.from([0x84]), cborText('DeviceAuthentication'), Buffer.from(transcriptHex, 'hex'), cborText(DOC_TYPE), Buffer.from([0xd8, 0x18, 0x41, 0xa0])
]);
const challenge = Buffer.concat([Buffer.from([0xd8, 0x18]), cborHead(2, deviceAuthentication.length), deviceAuthentication]).toString('hex');
out.holderBle = { session_transcript: transcriptHex, doc_type: DOC_TYPE, cases: [] };
for (const alg of Object.keys(SUITES)) {
  const [cryptosuite, hash] = SUITES[alg];
  const key = alg === 'ES256' ? holder : holderKey(alg);
  // ES256: the derived sd-2023 credential issued to this holder. Others: the same credential re-bound to their DID —
  // its issuer proof no longer verifies, which ldp_vc_device_authentication does not check (that is the reader's).
  const vc = alg === 'ES256' ? out.sd2023[0].credential : { ...out.sd2023[0].credential, credentialSubject: { ...out.sd2023[0].credential.credentialSubject, id: key.did } };
  const vpDocument = { '@context': ['https://www.w3.org/ns/credentials/v2'], type: ['VerifiablePresentation'], holder: key.did, verifiableCredential: [vc] };
  const proofConfig = { '@context': vpDocument['@context'], type: 'DataIntegrityProof', cryptosuite, created: CREATED, verificationMethod: `${key.did}#0`, proofPurpose: 'authentication', challenge };
  const hashData = await rdfcHashData(vpDocument, proofConfig, hash, documentLoader);
  const proofValue = alg.startsWith('ES')
    ? 'z' + base58.encode(nodeSign(hash, hashData, { key: key.privateKey, dsaEncoding: 'ieee-p1363' }))
    : 'u' + nodeSign(null, hashData, key.privateKey).toString('base64url');
  out.holderBle.cases.push({ alg, ldp_vc: JSON.stringify({ ...vpDocument, proof: { ...proofConfig, proofValue } }) });
}

writeFileSync(outPath,JSON.stringify(out, null, 2) + '\n');
console.log(`sd2023 ${out.sd2023.length}, issuerRdfc ${out.issuerRdfc.length}, holderVp ${out.holderVp.length}`);
for (const c of out.sd2023) console.log(c.curve, 'proofValue bytes', Buffer.from(c.credential.proof.proofValue.slice(1), 'base64url').length, JSON.stringify(c.credential.credentialSubject));
