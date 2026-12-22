// The browser half: fetch options, hand them to the authenticator, send back what it returns.

const status = document.querySelector('#status');

async function call(method, path, body) {
  const response = await fetch(path, { method, body: body && JSON.stringify(body) });
  const result = await response.json();
  if (!response.ok) throw new Error(result.error);
  return result;
}

const showName = ({ name }) => {
  status.textContent = name ? `Signed in as ${name}` : 'Not signed in';
};

async function run(action) {
  try {
    showName(await action());
  } catch (error) {
    status.textContent = `Failed: ${error.message}`;
  }
}

async function register(name) {
  const options = await call('POST', '/register/options', { name });
  const publicKey = PublicKeyCredential.parseCreationOptionsFromJSON(options);
  const credential = await navigator.credentials.create({ publicKey });
  return call('POST', '/register/verify', credential.toJSON());
}

async function login() {
  const options = await call('POST', '/login/options', {});
  const publicKey = PublicKeyCredential.parseRequestOptionsFromJSON(options);
  const credential = await navigator.credentials.get({ publicKey });
  return call('POST', '/login/verify', credential.toJSON());
}

document.querySelector('#register').addEventListener('submit', (event) => {
  event.preventDefault();
  run(() => register(new FormData(event.target).get('name')));
});
document.querySelector('#login').addEventListener('click', () => run(login));
document.querySelector('#logout').addEventListener('click', () => run(() => call('POST', '/logout', {})));

run(() => call('GET', '/me'));
