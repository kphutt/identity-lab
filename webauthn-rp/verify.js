// The relying party's checks, one line each, in the order WebAuthn Level 3 lists them.
// Registration is section 7.1, authentication is section 7.2.
//
// Pure functions: they get the browser's response and what the server expected, and either
// return the facts worth storing or throw. No I/O, no session state.

import { createHash, createPublicKey, verify } from 'node:crypto';

const ES256 = -7;
const RS256 = -257;
export const ALGORITHMS = [ES256, RS256];

export class CheckFailed extends Error {}

function check(ok, message) {
  if (!ok) throw new CheckFailed(message);
}

const sha256 = (data) => createHash('sha256').update(data).digest();

function decode(value, name) {
  check(typeof value === 'string', `${name} is missing`);
  return Buffer.from(value, 'base64url');
}

// What the browser says it was asked to do. The browser fills this in, not the page, which is
// why a phishing site cannot lie about its own origin here.
function checkClientData(bytes, type, expected) {
  let client;
  try {
    client = JSON.parse(new TextDecoder().decode(bytes));
  } catch {
    // Leaves client undefined, which the next check refuses.
  }
  check(client && typeof client === 'object', 'client data is not a JSON object');
  check(client.type === type, 'wrong ceremony type');
  check(client.challenge === expected.challenge, 'wrong challenge');
  check(client.origin === expected.origin, 'wrong origin');
  check(!client.crossOrigin && client.topOrigin === undefined, 'cross-origin frame');
}

// What the authenticator says, in the fixed binary layout of section 6.1:
// rpIdHash (32 bytes) | flags (1) | signCount (4) | credential data, at registration only.
function checkAuthenticatorData(bytes, expected) {
  check(bytes.length >= 37, 'authenticator data is too short');
  const flags = bytes[32];
  const backupEligible = Boolean(flags & 0x08);
  const backedUp = Boolean(flags & 0x10);

  check(bytes.subarray(0, 32).equals(sha256(expected.rpId)), 'wrong relying party ID');
  check(flags & 0x01, 'user was not present');
  check(flags & 0x04, 'user was not verified');
  check(backupEligible || !backedUp, 'backed up but not eligible for backup');

  return { signCount: bytes.readUInt32BE(33), backupEligible, hasCredential: Boolean(flags & 0x40) };
}

// aaguid (16 bytes) | id length (2) | id | public key in CBOR, which section 5.2.1.1 lets us skip.
function readCredentialId(bytes) {
  check(bytes.length >= 55, 'credential data is too short');
  const length = bytes.readUInt16BE(53);
  check(length > 0 && length <= 1023, 'credential ID has a bad length');
  check(bytes.length >= 55 + length, 'credential data is too short');
  return bytes.subarray(55, 55 + length).toString('base64url');
}

function importPublicKey(spki, algorithm) {
  let key;
  try {
    key = createPublicKey({ key: spki, format: 'der', type: 'spki' });
  } catch {
    // Leaves key undefined, which the next check refuses.
  }
  const { namedCurve, modulusLength } = key?.asymmetricKeyDetails ?? {};
  check(
    (algorithm === ES256 && key?.asymmetricKeyType === 'ec' && namedCurve === 'prime256v1') ||
      (algorithm === RS256 && key?.asymmetricKeyType === 'rsa' && modulusLength >= 2048),
    'public key does not match an algorithm we asked for',
  );
  return key;
}

export function verifyRegistration(credential, expected) {
  const response = credential.response ?? {};
  const authData = decode(response.authenticatorData, 'authenticatorData');

  checkClientData(decode(response.clientDataJSON, 'clientDataJSON'), 'webauthn.create', expected);
  const facts = checkAuthenticatorData(authData, expected);
  check(facts.hasCredential, 'no credential was created');
  const publicKey = importPublicKey(
    decode(response.publicKey, 'publicKey'),
    response.publicKeyAlgorithm,
  );
  const id = readCredentialId(authData);
  check(credential.id === id, 'credential ID does not match the authenticator data');

  return { id, publicKey, signCount: facts.signCount, backupEligible: facts.backupEligible };
}

// `record` is the stored credential that credential.id names, or undefined if there is none.
export function verifyAuthentication(credential, record, expected) {
  const response = credential.response ?? {};
  const authData = decode(response.authenticatorData, 'authenticatorData');
  const clientData = decode(response.clientDataJSON, 'clientDataJSON');
  const signature = decode(response.signature, 'signature');

  check(record, 'unknown credential');
  check(response.userHandle === record.userId, 'credential belongs to another user');
  checkClientData(clientData, 'webauthn.get', expected);
  const facts = checkAuthenticatorData(authData, expected);
  check(facts.backupEligible === record.backupEligible, 'backup eligibility changed');

  // Both algorithms hash with SHA-256; the key type picks ECDSA or RSA PKCS#1 v1.5.
  const signed = Buffer.concat([authData, sha256(clientData)]);
  check(verify('sha256', signed, record.publicKey, signature), 'bad signature');

  // Synced passkeys usually report 0 every time, so 0 after 0 is fine. Anything else must go up.
  check(
    facts.signCount > record.signCount || (facts.signCount === 0 && record.signCount === 0),
    'signature counter did not go up',
  );

  return { signCount: facts.signCount };
}
