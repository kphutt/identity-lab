// End to end over HTTP: a real server, and a software authenticator with real generated keys.
// Every refusal test starts from a response that would pass and changes one thing.

import assert from 'node:assert/strict';
import { createHash, generateKeyPairSync, randomBytes, sign } from 'node:crypto';
import { Agent, request } from 'node:http';
import { afterEach, beforeEach, describe, it } from 'node:test';
import { startRelyingParty } from './server.js';

const UP = 0x01, UV = 0x04, BE = 0x08, BS = 0x10, AT = 0x40;
const b64 = (data) => Buffer.from(data).toString('base64url');
const sha256 = (data) => createHash('sha256').update(data).digest();

let server, origin, clock, alice, passkey;

function createPasskey(kind = 'ec', options = { namedCurve: 'P-256' }, algorithm = -7) {
  return { ...generateKeyPairSync(kind, options), algorithm, id: randomBytes(16), signCount: 1 };
}

function authenticatorData(key, change, attested) {
  const head = Buffer.alloc(37);
  sha256(change.rpId ?? 'localhost').copy(head);
  head[32] = change.flags ?? (UP | UV | (attested ? AT : 0));
  head.writeUInt32BE(change.signCount ?? key.signCount, 33);
  if (!attested) return head;
  const length = Buffer.alloc(2);
  length.writeUInt16BE(change.idLength ?? key.id.length);
  // The CBOR public key would follow; the server reads the browser's DER copy instead.
  return Buffer.concat([head, Buffer.alloc(16), length, key.id]);
}

const clientData = (type, options, change) =>
  Buffer.from(JSON.stringify({ type, challenge: options.challenge, origin, crossOrigin: false, ...change }));

function attest(key, options, change = {}) {
  key.userHandle = options.user.id;
  return {
    id: change.id ?? b64(key.id),
    type: 'public-key',
    response: {
      clientDataJSON: b64(clientData('webauthn.create', options, change.client)),
      authenticatorData: b64(change.authData ?? authenticatorData(key, change, true)),
      publicKey: b64(change.publicKey ?? key.publicKey.export({ format: 'der', type: 'spki' })),
      publicKeyAlgorithm: key.algorithm,
    },
  };
}

function assertion(key, options, change = {}) {
  const client = clientData('webauthn.get', options, change.client);
  const authData = authenticatorData(key, { signCount: ++key.signCount, ...change }, false);
  const signature = sign('sha256', Buffer.concat([authData, sha256(client)]), change.signWith ?? key.privateKey);
  return {
    id: b64(key.id),
    type: 'public-key',
    response: {
      clientDataJSON: b64(client),
      authenticatorData: b64(authData),
      signature: b64(signature),
      userHandle: change.userHandle ?? key.userHandle,
    },
  };
}

// A browser reduced to its cookie jar.
class Browser {
  cookies = {};

  async call(method, path, body, headers = { Origin: origin }) {
    const cookie = Object.entries(this.cookies).map((pair) => pair.join('=')).join('; ');
    const response = await fetch(origin + path, {
      method,
      headers: { ...headers, Cookie: cookie },
      body: body && (typeof body === 'string' ? body : JSON.stringify(body)),
    });
    for (const line of response.headers.getSetCookie()) {
      const [name, value] = line.split(';')[0].split('=');
      if (value) this.cookies[name] = value;
      else delete this.cookies[name];
    }
    return { status: response.status, headers: response.headers, body: await response.json() };
  }

  post(path, body = {}, headers) {
    return this.call('POST', path, body, headers);
  }

  async register(name, key, change) {
    const { body: options } = await this.post('/register/options', { name });
    return this.post('/register/verify', attest(key, options, change));
  }

  async login(key, change) {
    const { body: options } = await this.post('/login/options');
    return this.post('/login/verify', assertion(key, options, change));
  }

  async whoAmI() {
    return (await this.call('GET', '/me')).body.name;
  }
}

async function refused(result, error, browser) {
  const { status, body } = await result;
  assert.deepEqual({ status, error: body.error }, { status: 400, error });
  if (browser) assert.equal(await browser.whoAmI(), null);
}

beforeEach(async () => {
  clock = 0;
  server = await startRelyingParty({ port: 0, now: () => clock });
  origin = `http://localhost:${server.address().port}`;
  alice = new Browser();
  passkey = createPasskey();
});

afterEach(() => {
  server.closeAllConnections();
  server.close();
});

describe('success', () => {
  it('registers a passkey, signs out and signs in with it', async () => {
    assert.equal(await alice.whoAmI(), null);
    assert.deepEqual((await alice.register('alice', passkey)).body, { name: 'alice' });
    assert.equal(await alice.whoAmI(), 'alice');
    await alice.post('/logout');
    assert.equal(await alice.whoAmI(), null);
    assert.deepEqual((await alice.login(passkey)).body, { name: 'alice' });
    assert.equal(await alice.whoAmI(), 'alice');
  });

  it('ends the old session on the server at sign-out and at the next sign-in', async () => {
    const thief = new Browser();
    await alice.register('alice', passkey);
    thief.cookies = { ...alice.cookies };
    assert.equal(await thief.whoAmI(), 'alice');
    await alice.login(passkey);
    assert.equal(await thief.whoAmI(), null);
    thief.cookies = { ...alice.cookies };
    await alice.post('/logout');
    assert.equal(await thief.whoAmI(), null);
  });

  it('accepts an RSA passkey', async () => {
    const rsa = createPasskey('rsa', { modulusLength: 2048 }, -257);
    await alice.register('alice', rsa);
    assert.equal((await new Browser().login(rsa)).status, 200);
  });

  it('accepts a synced passkey, whose counter stays at 0', async () => {
    const synced = { flags: UP | UV | BE | BS, signCount: 0 };
    await alice.register('alice', passkey, { ...synced, flags: synced.flags | AT });
    assert.equal((await new Browser().login(passkey, synced)).status, 200);
    assert.equal((await new Browser().login(passkey, synced)).status, 200);
  });
});

describe('sign-in refuses', () => {
  let browser;
  beforeEach(async () => {
    await alice.register('alice', passkey);
    browser = new Browser();
  });

  const cases = [
    ['a wrong origin', { client: { origin: 'http://localhost.evil.test' } }, 'wrong origin'],
    ['a challenge it did not issue', { client: { challenge: b64('guess') } }, 'wrong challenge'],
    ['a registration response', { client: { type: 'webauthn.create' } }, 'wrong ceremony type'],
    ['a cross-origin frame', { client: { crossOrigin: true } }, 'cross-origin frame'],
    ['a named top origin', { client: { topOrigin: 'http://evil.test' } }, 'cross-origin frame'],
    ['a wrong relying party ID', { rpId: 'evil.test' }, 'wrong relying party ID'],
    ['no user presence', { flags: UV }, 'user was not present'],
    ['no user verification', { flags: UP }, 'user was not verified'],
    ['a backup state without eligibility', { flags: UP | UV | BS }, 'backed up but not eligible for backup'],
    ['a changed backup eligibility', { flags: UP | UV | BE }, 'backup eligibility changed'],
    ['a signature from another key', { signWith: createPasskey().privateKey }, 'bad signature'],
  ];
  for (const [name, change, error] of cases) {
    it(name, () => refused(browser.login(passkey, change), error, browser));
  }

  it("one user's passkey presented as another user", async () => {
    const bobKey = createPasskey();
    await new Browser().register('bob', bobKey);
    const change = { userHandle: bobKey.userHandle };
    await refused(browser.login(passkey, change), 'credential belongs to another user', browser);
  });

  it('client data that is not a JSON object', async () => {
    for (const text of ['{', 'null']) {
      const { body: options } = await browser.post('/login/options');
      const response = assertion(passkey, options);
      response.response.clientDataJSON = b64(text);
      await refused(browser.post('/login/verify', response), 'client data is not a JSON object', browser);
    }
  });

  it('an unknown credential', () =>
    refused(browser.login({ ...createPasskey(), userHandle: passkey.userHandle }), 'unknown credential', browser));

  it('a counter that goes backwards, stands still or drops to 0', async () => {
    assert.equal((await alice.login(passkey, { signCount: 10 })).status, 200);
    for (const signCount of [9, 10, 0]) {
      await refused(browser.login(passkey, { signCount }), 'signature counter did not go up', browser);
    }
    assert.equal((await browser.login(passkey, { signCount: 11 })).status, 200);
  });

  it('a replayed response, with the old cookie or a new challenge', async () => {
    const { body: options } = await browser.post('/login/options');
    const { ceremony } = browser.cookies;
    const response = assertion(passkey, options);
    assert.equal((await browser.post('/login/verify', response)).status, 200);

    const thief = new Browser();
    thief.cookies = { ceremony };
    await refused(thief.post('/login/verify', response), 'no challenge is waiting for this response', thief);
    await thief.post('/login/options');
    await refused(thief.post('/login/verify', response), 'wrong challenge', thief);
  });

  it('a second try at a challenge after a failed one', async () => {
    const { body: options } = await browser.post('/login/options');
    await refused(browser.post('/login/verify', assertion(passkey, options, { flags: UP })), 'user was not verified');
    await refused(
      browser.post('/login/verify', assertion(passkey, options)),
      'no challenge is waiting for this response',
      browser,
    );
  });

  it('a challenge that expired', async () => {
    const { body: options } = await browser.post('/login/options');
    clock = options.timeout;
    await refused(
      browser.post('/login/verify', assertion(passkey, options)),
      'no challenge is waiting for this response',
      browser,
    );
  });

  it('a challenge issued for registration', async () => {
    const { body: options } = await browser.post('/register/options', { name: 'bob' });
    await refused(
      browser.post('/login/verify', assertion(passkey, options)),
      'no challenge is waiting for this response',
      browser,
    );
  });
});

describe('registration refuses', () => {
  const rsa1024 = generateKeyPairSync('rsa', { modulusLength: 1024 });
  const p384 = generateKeyPairSync('ec', { namedCurve: 'P-384' });
  const badKey = 'public key does not match an algorithm we asked for';
  const cases = [
    ['a wrong origin', { client: { origin: 'http://localhost.evil.test' } }, 'wrong origin'],
    ['a challenge it did not issue', { client: { challenge: b64('guess') } }, 'wrong challenge'],
    ['a sign-in response', { client: { type: 'webauthn.get' } }, 'wrong ceremony type'],
    ['a wrong relying party ID', { rpId: 'evil.test' }, 'wrong relying party ID'],
    ['no user verification', { flags: UP | AT }, 'user was not verified'],
    ['authenticator data with no credential', { flags: UP | UV }, 'no credential was created'],
    ['short authenticator data', { authData: Buffer.alloc(36) }, 'authenticator data is too short'],
    ['an ID longer than the data', { idLength: 17 }, 'credential data is too short'],
    ['an ID over 1023 bytes', { idLength: 1024 }, 'credential ID has a bad length'],
    ['an empty ID', { idLength: 0 }, 'credential ID has a bad length'],
    ['an ID the authenticator did not report', { id: b64('other') }, 'credential ID does not match the authenticator data'],
    ['a key that is not a key', { publicKey: Buffer.from('junk') }, badKey],
    ['a curve it did not ask for', { publicKey: p384.publicKey.export({ format: 'der', type: 'spki' }) }, badKey],
  ];
  for (const [name, change, error] of cases) {
    it(name, () => refused(alice.register('alice', passkey, change), error, alice));
  }

  it('an RSA key under 2048 bits', () =>
    refused(alice.register('alice', { ...passkey, ...rsa1024, algorithm: -257 }), badKey, alice));

  it('a key whose type does not match the algorithm it claims', async () => {
    const rsa = createPasskey('rsa', { modulusLength: 2048 }, -7);
    await refused(alice.register('alice', rsa), badKey, alice);
    await refused(alice.register('alice', { ...passkey, algorithm: -257 }), badKey, alice);
  });

  it('authenticator data cut off before the credential ID', async () => {
    const authData = authenticatorData(passkey, {}, true).subarray(0, 54);
    await refused(alice.register('alice', passkey, { authData }), 'credential data is too short', alice);
  });

  it('a credential that is already registered', async () => {
    await alice.register('alice', passkey);
    const mallory = new Browser();
    await refused(mallory.register('mallory', passkey), 'credential is already registered', mallory);
  });

  it('a name that is taken, even when both asked before either finished', async () => {
    const mallory = new Browser();
    const { body: options } = await mallory.post('/register/options', { name: 'alice' });
    await alice.register('alice', passkey);
    await refused(mallory.post('/register/options', { name: 'alice' }), 'that name is taken');
    await refused(mallory.post('/register/verify', attest(createPasskey(), options)), 'that name is taken', mallory);
  });

  it('a name with other characters', () =>
    refused(alice.post('/register/options', { name: '<b>' }), 'use 1 to 32 lowercase letters or digits'));
});

describe('the server', () => {
  it('listens on the loopback address only', () =>
    assert.ok(['127.0.0.1', '::1'].includes(server.address().address)));

  it('refuses a POST from another origin', async () => {
    const result = await alice.post('/login/options', {}, { Origin: 'http://localhost:1' });
    assert.equal(result.status, 403);
  });

  it('has no other routes', async () => {
    for (const path of ['/server.js', '/toString', '/me?x']) {
      assert.equal((await alice.call('GET', path)).status, 404);
    }
  });

  it('refuses a body that is not a small JSON object', async () => {
    await refused(alice.post('/login/verify', '{'), 'request is not a JSON object');
    await refused(alice.post('/login/verify', 'null'), 'request is not a JSON object');
    await refused(alice.post('/login/verify', ' '.repeat(65537)), 'request is too large');
  });

  it('still answers on the same connection after refusing a huge body', async (t) => {
    const agent = new Agent({ keepAlive: true, maxSockets: 1 });
    t.after(() => agent.destroy());
    const post = (path, body) => new Promise((resolve, reject) => {
      const headers = { Origin: origin, 'Content-Length': body.length };
      const call = request(origin + path, { method: 'POST', agent, headers, timeout: 3000 }, (response) =>
        response.resume().on('end', () => resolve([response.statusCode, call.reusedSocket])));
      call.on('timeout', () => call.destroy(new Error('no reply in 3s'))).on('error', reject).end(body);
    });
    assert.deepEqual(await post('/login/verify', ' '.repeat(1024 * 1024)), [400, false]);
    assert.deepEqual(await post('/login/options', '{}'), [200, true]);
  });

  it('refuses a response with nothing in it', async () => {
    await alice.post('/login/options');
    await refused(alice.post('/login/verify', { response: null }), 'authenticatorData is missing', alice);
  });

  it('asks the browser to verify the user, for a new passkey and at sign-in', async () => {
    const register = (await alice.post('/register/options', { name: 'alice' })).body;
    assert.equal(register.authenticatorSelection.userVerification, 'required');
    assert.equal((await alice.post('/login/options')).body.userVerification, 'required');
  });

  it('does not let another site put it in a frame', async () => {
    const { headers } = await alice.post('/login/options');
    assert.match(headers.get('content-security-policy'), /frame-ancestors 'none'/);
  });

  it('keeps its cookies away from scripts and other sites', async () => {
    const { headers } = await alice.post('/login/options');
    assert.match(headers.getSetCookie()[0], /; Path=\/; HttpOnly; SameSite=Strict$/);
  });
});
