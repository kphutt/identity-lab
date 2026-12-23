// A WebAuthn relying party on localhost. Everything it knows lives in the Maps below and is
// gone when the process stops.

import { randomBytes } from 'node:crypto';
import { readFileSync, realpathSync } from 'node:fs';
import { createServer } from 'node:http';
import { fileURLToPath } from 'node:url';
import { ALGORITHMS, CheckFailed, verifyAuthentication, verifyRegistration } from './verify.js';

const RP_ID = 'localhost';
const CEREMONY_MS = 5 * 60 * 1000;
const MAX_BODY_BYTES = 64 * 1024;

const random = (bytes) => randomBytes(bytes).toString('base64url');
const file = (name, type) => ({ type, body: readFileSync(new URL(`./public/${name}`, import.meta.url)) });

const PAGES = {
  '/': file('index.html', 'text/html; charset=utf-8'),
  '/app.js': file('app.js', 'text/javascript; charset=utf-8'),
};

// Port 0 picks a free one. Resolves to the listening server.
export function startRelyingParty({ port, now = Date.now }) {
  const userNames = new Map(); // user ID -> name
  const credentials = new Map(); // credential ID -> { userId, publicKey, signCount, backupEligible }
  const ceremonies = new Map(); // ceremony cookie -> { type, challenge, expires, user }
  const sessions = new Map(); // session cookie -> user ID

  const nameTaken = (name) => [...userNames.values()].includes(name);

  // Remember what we asked for, under a cookie only this browser holds.
  function begin(type, user) {
    for (const [id, ceremony] of ceremonies) if (ceremony.expires <= now()) ceremonies.delete(id);
    const id = random(32);
    const challenge = random(32);
    ceremonies.set(id, { type, challenge, user, expires: now() + CEREMONY_MS });
    return { challenge, cookies: { ceremony: id } };
  }

  // Forget the challenge before checking anything, so no response gets a second try at it.
  function finish(type, cookies) {
    const ceremony = ceremonies.get(cookies.ceremony);
    ceremonies.delete(cookies.ceremony);
    if (ceremony?.type !== type || ceremony.expires <= now()) {
      throw new CheckFailed('no challenge is waiting for this response');
    }
    return { user: ceremony.user, challenge: ceremony.challenge, origin: origin(), rpId: RP_ID };
  }

  function signIn(userId, cookies) {
    sessions.delete(cookies.session);
    const session = random(32);
    sessions.set(session, userId);
    return { body: { name: userNames.get(userId) }, cookies: { session, ceremony: '' } };
  }

  const routes = {
    'GET /me': (_, cookies) => ({ body: { name: userNames.get(sessions.get(cookies.session)) ?? null } }),

    'POST /register/options': ({ name }) => {
      if (typeof name !== 'string' || !/^[a-z0-9]{1,32}$/.test(name)) {
        throw new CheckFailed('use 1 to 32 lowercase letters or digits');
      }
      if (nameTaken(name)) throw new CheckFailed('that name is taken');
      const user = { id: random(64), name };
      const { challenge, cookies } = begin('register', user);
      const body = {
        challenge,
        rp: { id: RP_ID, name: 'identity-lab' },
        user: { ...user, displayName: name },
        pubKeyCredParams: ALGORITHMS.map((alg) => ({ type: 'public-key', alg })),
        authenticatorSelection: { residentKey: 'required', userVerification: 'required' },
        attestation: 'none',
        timeout: CEREMONY_MS,
      };
      return { body, cookies };
    },

    'POST /register/verify': (credential, cookies) => {
      const expected = finish('register', cookies);
      const { id, ...facts } = verifyRegistration(credential, expected);
      if (credentials.has(id)) throw new CheckFailed('credential is already registered');
      // Two browsers may have asked for the same name; the first to finish gets it.
      if (nameTaken(expected.user.name)) throw new CheckFailed('that name is taken');
      userNames.set(expected.user.id, expected.user.name);
      credentials.set(id, { userId: expected.user.id, ...facts });
      return signIn(expected.user.id, cookies);
    },

    // No name and no allowCredentials: the passkey itself says who is signing in.
    'POST /login/options': () => {
      const { challenge, cookies } = begin('login');
      const body = { challenge, rpId: RP_ID, userVerification: 'required', timeout: CEREMONY_MS };
      return { body, cookies };
    },

    'POST /login/verify': (credential, cookies) => {
      const expected = finish('login', cookies);
      const record = credentials.get(credential.id);
      const { signCount } = verifyAuthentication(credential, record, expected);
      record.signCount = signCount;
      return signIn(record.userId, cookies);
    },

    'POST /logout': (_, cookies) => {
      sessions.delete(cookies.session);
      return { body: {}, cookies: { session: '' } };
    },
  };

  const server = createServer(async (request, response) => {
    response.setHeader('Cache-Control', 'no-store');
    response.setHeader('Content-Security-Policy', "default-src 'self'; frame-ancestors 'none'");
    response.setHeader('X-Content-Type-Options', 'nosniff');
    const reply = (status, type, body) => response.writeHead(status, { 'Content-Type': type }).end(body);
    const json = (status, body) => reply(status, 'application/json', JSON.stringify(body));

    const page = request.method === 'GET' && Object.hasOwn(PAGES, request.url) && PAGES[request.url];
    if (page) return reply(200, page.type, page.body);
    const route = `${request.method} ${request.url}`;
    if (!Object.hasOwn(routes, route)) return json(404, { error: 'not found' });
    if (request.method === 'POST' && request.headers.origin !== origin()) {
      return json(403, { error: 'request came from another site' });
    }

    try {
      const body = request.method === 'POST' ? await readJson(request) : {};
      const result = routes[route](body, readCookies(request));
      response.setHeader('Set-Cookie', Object.entries(result.cookies ?? {}).map(
        ([name, value]) => `${name}=${value}; Path=/; HttpOnly; SameSite=Strict${value ? '' : '; Max-Age=0'}`,
      ));
      json(200, result.body);
    } catch (error) {
      const known = error instanceof CheckFailed;
      if (!known) console.error(error);
      json(known ? 400 : 500, { error: known ? error.message : 'server error' });
    }
  });

  // URL drops the port when it is 80, as browsers do.
  const origin = () => new URL(`http://${RP_ID}:${server.address().port}`).origin;
  return new Promise((resolve, reject) => {
    server.once('error', reject);
    server.listen(port, 'localhost', () => resolve(server));
  });
}

async function readJson(request) {
  let text = '';
  for await (const chunk of request.setEncoding('utf8')) {
    // Read past the limit but keep nothing, or the connection can't carry another request.
    if (text.length <= MAX_BODY_BYTES) text += chunk;
  }
  if (text.length > MAX_BODY_BYTES) throw new CheckFailed('request is too large');
  let body;
  try {
    body = JSON.parse(text);
  } catch {
    // Leaves body undefined, which the next line refuses.
  }
  if (!body || typeof body !== 'object') throw new CheckFailed('request is not a JSON object');
  return body;
}

function readCookies(request) {
  const pairs = (request.headers.cookie ?? '').split('; ').map((pair) => pair.split('='));
  return Object.fromEntries(pairs);
}

if (process.argv[1] && realpathSync(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const server = await startRelyingParty({ port: Number(process.env.PORT ?? 3000) });
  console.log(`Open http://localhost:${server.address().port} (Ctrl+C to stop)`);
}
