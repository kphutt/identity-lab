// Installs and runs every lesson, then checks what it printed.
//
//   node --test walkthroughs/lessons.test.js
//
// A lesson exits 0 even when a token check goes the wrong way: it just prints ACCEPTED where it
// should print REJECTED. So an exit code proves little. Each lesson below lists the lines it must
// print, in order, whose text depends on a real check: a signature, a hash, a claim, a counter.
// A string must match a whole line. A RegExp covers lines that hold random values.
//
// Each lesson that verifies a signature also presents a bad one that must be rejected. In lessons
// 1, 3, 5, 8 and 9 the good and the bad one go through the same function. So a verifier that starts
// accepting everything fails here. A step that stops calling its verifier does not.

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { existsSync, readdirSync } from 'node:fs';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { installDeps } from './shared/cli.js';

const EXPERIMENTS = fileURLToPath(new URL('./experiments/', import.meta.url));

const NO_KEY = 'Error: "no applicable key found in the JSON Web Key Set"';

// WebAuthn ES256 signatures are ASN.1 DER: a SEQUENCE (30) holding two INTEGERs (02). The raw
// r||s form that JWTs use is always 64 bytes and fails these.
const DER_START = '30[34][0-9a-f]02[12][0-9a-f]';
const DER_LENGTH = /"sig": <(?!64 )\d+ bytes>/;

const LESSONS = {
  '01-oidc-tokens': [
    '"https://idp.example.com" === "https://idp.example.com"',
    '"client-app-xyz" === "client-app-xyz"',
    /Computed: "([\w-]{22})" === "\1"/,
    'Result: REJECTED ✅',
    'Error: ""exp" claim timestamp check failed"',
    'Result: REJECTED ✅',
    'Error: "signature verification failed"',
    'Result: REJECTED ✅',
    'Error: "unexpected "iss" claim value"',
  ],
  // The accept and reject lines in this lesson are fixed text. The key thumbprint is computed:
  // the one inside the token must be the client key's.
  '02-sender-constraint': [
    /JWK Thumbprint \(jkt\): ([\w-]{43})\n[\s\S]*?"jkt": "\1"/,
  ],
  '03-webauthn': [
    /1 \(kty\)  → 2 [\s\S]*?3 \(alg\)  → -7 [\s\S]*?-1 \(crv\)  → 1 /,
    /"fmt": "none"/,
    new RegExp(`3\\. Signature .*:\\n *${DER_START}`),
    'Result: ✓ Signature valid',
    'Same signature, but the UV flag flipped: ✗ Signature invalid',
    '✓ Counter increased — not a clone',
    /"fmt": "packed"/,
    DER_LENGTH,
  ],
  '04-oauth2-par': [
    /= "([\w-]{43})"\n\s*Stored code_challenge:\n\s*= "\1"/,
    'Match: YES ✅',
  ],
  '05-passkeys': [
    DER_LENGTH,
    new RegExp(`Signature: ${DER_START}`),
    'Verify with stored public key: ✓ Signature valid',
    'Same signature, but the UV flag flipped: ✗ Signature invalid',
  ],
  '06-jwks-rotation': [
    '4. jose.jwtVerify() → ACCEPTED ✅',
    'jose.jwtVerify() → ACCEPTED ✅',
    'jose.jwtVerify() → REJECTED ✗',
    NO_KEY,
    'token-A against JWKS=[A,B] → ACCEPTED ✅',
    'token-B against JWKS=[B] (after A removed) → ACCEPTED ✅',
    'token-A against JWKS=[B] → REJECTED ✗',
    NO_KEY,
    'Forged token against JWKS=[A,B] → ACCEPTED ⚠️',
    'Legitimate token-A against JWKS=[B] → REJECTED ✗',
    NO_KEY,
    'Forged token against JWKS=[B] → REJECTED ✅',
    NO_KEY,
  ],
  // This lesson makes no checks. All we can prove is that it runs to the end.
  '07-scim': [],
  '08-caep': [
    'Same SET with its jti edited → REJECTED ✅ (signature verification failed)',
    'iss = "https://idp.example.com" — trusted',
    /jti = "\w+" — first time seen \(accept\)/,
    /jti "\w+" — already seen \(would reject duplicate\)/,
    /jti "\w+" — new \(accepted\)/,
    '✅ Signature verified, iss trusted, jti new',
  ],
  '09-workload-identity': [
    'Same token with its sub edited → REJECTED ✅ (signature verification failed)',
    'Matches configured Workload Identity Pool trust — accepted',
    'Matches IAM policy binding — authorized',
    'Token was intended for this STS — accepted',
    '✅ Subject: spiffe://example.org/ns/payments/sa/payment-api',
  ],
};

// The union, so a folder with no entry here and an entry with no folder both fail.
const names = [...new Set([...Object.keys(LESSONS), ...foldersOnDisk()])].sort();
const passed = new Set();

for (const name of names) {
  test(name, () => {
    const dir = join(EXPERIMENTS, name);
    assert.ok(existsSync(join(dir, 'run.js')), 'the lesson is missing: no run.js');
    assert.ok(LESSONS[name], 'the lesson has no entry in lessons.test.js');

    installDeps(dir);
    const run = spawnSync(process.execPath, ['run.js', '--no-pause'], {
      cwd: dir,
      encoding: 'utf8',
      stdio: ['ignore', 'pipe', 'pipe'],
      timeout: 60_000,
    });
    assert.equal(run.status, 0, `exit code ${run.status} ${run.error ?? ''}\n${run.stderr}`);

    // Every lesson ends with a practice prompt, so its absence means the lesson stopped early.
    let rest = run.stdout;
    for (const expected of [...LESSONS[name], /PRACTICE: /]) {
      const found = toRegExp(expected).exec(rest);
      assert.ok(found, `did not print, in order: ${expected}`);
      rest = rest.slice(found.index + found[0].length);
    }
    passed.add(name);
  });
}

// Counted here, not by the test runner, because the runner exits 0 when a test is skipped.
process.on('exit', () => {
  const failed = names.filter(name => !passed.has(name));
  if (failed.length > 0) {
    console.log(`Not passed: ${failed.join(', ')}`);
    process.exitCode = 1;
  }
  console.log(`${passed.size} of ${names.length} passed`);
});

function foldersOnDisk() {
  return readdirSync(EXPERIMENTS, { withFileTypes: true })
    .filter(entry => entry.isDirectory())
    .map(entry => entry.name);
}

function toRegExp(expected) {
  if (expected instanceof RegExp) return expected;
  return new RegExp(`^ *${expected.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')} *$`, 'm');
}
