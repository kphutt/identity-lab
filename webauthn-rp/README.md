# WebAuthn relying party

A small site that registers passkeys and signs people in with them, in a real browser. The relying party is the site's server: the side that decides whether to trust what the browser sends back.

The [WebAuthn walkthrough](../walkthroughs/experiments/03-webauthn/) simulates both sides in a terminal and explains the bytes. Here the browser and authenticator are real, and the server has to say no when something is wrong.

## Run it

You need Node.js 18+ and a recent browser. There are no packages to install.

```bash
cd webauthn-rp
npm start
```

Open <http://localhost:3000>. Use `localhost`, not `127.0.0.1`, because the passkey is bound to that name. Set `PORT` to use another port.

Register a passkey, sign out, then sign in with it. Without a fingerprint reader or security key, use Chrome's [virtual authenticator](https://developer.chrome.com/docs/devtools/webauthn). It also lets you delete a passkey or turn off user verification and watch sign-in fail.

## What the server checks

[`verify.js`](verify.js) holds these checks, one per line. [`server.js`](server.js) issues each challenge and remembers which browser it went to.

| Check | What gets through without it | Spec |
|-------|------------------------------|------|
| Challenge is the one we issued, used once, under 5 minutes old | A captured response, replayed | [§13.4.3](https://www.w3.org/TR/webauthn-3/#sctn-cryptographic-challenges) |
| Origin is exactly this site | A response made for another site | [§13.4.9](https://www.w3.org/TR/webauthn-3/#sctn-validating-origin) |
| Relying party ID hash is ours | A credential scoped to another domain | [§6.1](https://www.w3.org/TR/webauthn-3/#sctn-authenticator-data) |
| User was present and verified | A stolen key used without its PIN or fingerprint | [§6.1](https://www.w3.org/TR/webauthn-3/#sctn-authenticator-data) |
| Credential belongs to the user it claims | On a site that signs in the claimed user, one user's passkey opening another's account. This server signs in the passkey's owner, so here it only catches a mismatched response | [§7.2](https://www.w3.org/TR/webauthn-3/#sctn-verifying-assertion) step 6 |
| Signature matches the stored public key | Anyone who knows a credential ID | [§7.2](https://www.w3.org/TR/webauthn-3/#sctn-verifying-assertion) |
| Signature counter went up | Some cloned authenticators | [§6.1.1](https://www.w3.org/TR/webauthn-3/#sctn-sign-counter) |

The full procedures are [§7.1](https://www.w3.org/TR/webauthn-3/#sctn-registering-a-new-credential) for registration and [§7.2](https://www.w3.org/TR/webauthn-3/#sctn-verifying-assertion) for sign-in.

Two choices to know about:

- **No attestation.** Attestation is a signed statement of which device made the key. This server asks for none, so it doesn't know. That also means it can skip the CBOR (a binary format) and use the public key and authenticator data the browser has already unpacked, as [§5.2.1.1](https://www.w3.org/TR/webauthn-3/#sctn-public-key-easy) describes.
- **A counter that doesn't go up fails the sign-in.** The spec calls this a sign of cloning, not proof, and leaves the response to the site. Synced passkeys usually report 0 every time, which is allowed, so the counter says nothing about them.

## Tests

```bash
npm test
```

The tests run the real server against a software authenticator with freshly generated keys. Each refusal test starts from a response that would pass and changes one thing.

## What it doesn't do

This is for learning, not for production. For a real site, use a maintained library such as [SimpleWebAuthn](https://simplewebauthn.dev/).

- Users, passkeys and sessions live in memory and vanish when the server stops. The passkey stays on your device, so delete it there.
- It runs on localhost over plain HTTP. The cookies have no `Secure` flag, and sessions don't expire.
- Each user gets one passkey. There is no way to add a second or recover a lost one.
- Error messages name the check that failed, and registration says when a name is taken. Both help you learn, and both help an attacker.
- There is no rate limiting.
