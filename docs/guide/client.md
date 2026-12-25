# Client and OpenAPI

Two ways to call the routes without writing each request by hand: a typed client, and a description of the routes
for your API document.

## The client

`brace-auth/client` has typed calls for every route your pages call. It imports nothing and uses `fetch`, so it runs
in a browser and on a server.

```ts
import { createClient, needsCode, AuthError } from 'brace-auth/client';

const auth = createClient<{ id: string; email: string; role: string }>({ baseUrl: '/auth' });

try {
  const result = await auth.login(email, password);
  if (needsCode(result)) {
    // two-factor is on: ask for the code, then
    await auth.loginCode(result.ticket, code);
  }
  const { user } = await auth.me();
} catch (e) {
  if (e instanceof AuthError && e.code === 'invalid_credentials') showWrongPassword();
  else throw e;
}
```

| Option | |
| --- | --- |
| `baseUrl` | Where the routes are mounted: `/auth`, or `https://api.example.com/auth` |
| `fetch` | Another `fetch`, such as in a test |
| `token` | Where the token is kept: `{ get(), set(token) }`. The default is memory, so a reload forgets it |
| `credentials` | Passed to `fetch`; `'include'` for cookie sessions on another origin |

### The token

A sign-in that gives a token hands it to the store, and every later call sends it. `logout()` clears it. To keep it
across reloads, give a store of your own:

```ts
const auth = createClient({
  baseUrl: '/auth',
  token: { get: () => sessionStorage.getItem('token'), set: (t) => (t ? sessionStorage.setItem('token', t) : sessionStorage.removeItem('token')) },
});
```

A token that a page script can read can be taken by any script on the page; see
[On the client](security.md#on-the-client). With [cookie sessions](sessions.md#cookie-sessions) no token is given, the
store stays empty, and the browser sends the cookie itself.

### Failures

A route that answers with a failure throws an `AuthError`:

| Member | |
| --- | --- |
| `status` | The HTTP status |
| `code` | The `error` of the answer, such as `invalid_credentials`; see [Errors](api.md#errors). An answer without one gives `http_` and the status, such as `http_404` for a route that is not turned on |
| `issues` | What is wrong with each field, when `code` is `invalid` |
| `retryAfter` | Seconds to wait, when `code` is `too_many_attempts` |
| `body` | The whole answer |

### The calls

| Call | Route |
| --- | --- |
| `status()`, `me()`, `logout()` | `GET /status`, `GET /me`, `POST /logout` |
| `setup(email, password)`, `login(email, password)`, `loginCode(ticket, code)` | `POST /setup`, `/login`, `/login/code` |
| `signUp.request(email, password, extra?)`, `signUp.confirm(token, password)` | `POST /signup`, `/signup/confirm`; `extra` is for the honeypot field |
| `twoFactor.state()`, `.setup()`, `.enable(code, password?)`, `.backupCodes(code)`, `.disable(code, password?)` | The `/two-factor` routes |
| `invite.get(token)`, `invite.accept(token, password)` | `GET` and `POST /invite/:token` |
| `passwordReset.request(email)`, `.confirm(token, password)` | `POST /password-reset`, `/password-reset/confirm` |
| `magicLink.request(email)`, `.confirm(token)` | `POST /magic-link`, `/magic-link/confirm` |
| `emailCode.request(email)`, `.confirm(email, code)` | `POST /email-code`, `/email-code/confirm` |
| `account.changePassword(newPassword, password?)`, `.changeEmail(email, password?)`, `.confirmEmail(token)`, `.delete(password?)` | `POST /password`, `/email`, `/email/confirm`, `/account/delete` |
| `sessions.list()`, `.revoke(id)`, `.revokeOthers()` | `GET /sessions`, `DELETE /sessions/:id`, `DELETE /sessions` |
| `apiKeys.list()`, `.create(name, { password, days })`, `.revoke(id)` | The `/api-keys` routes |
| `passkeys.registrationOptions()`, `.register(response, { name, password })`, `.list()`, `.remove(id, password?)`, `.loginOptions()`, `.login(response)`, `.secondOptions(ticket)`, `.second(ticket, response)` | The routes of `createPasskeys` |
| `providers.start(name, { link })`, `.finish(name, callbackUrl, binding)`, `.identities()`, `.unlink(name, password?)` | The routes of `createOAuth` |

A sign-in gives `{ user, token? }` or `{ twoFactor: true, ticket }`; `needsCode(result)` tells them apart. Two calls
can answer something else, which is not a sign-in: `providers.finish` gives `{ linked: true }` when it linked a
provider, and `signUp.request` gives `{ ok: true }` when the sign-up is verified by email.

## OpenAPI

`openApi(options)` from `brace-auth` gives the routes as a fragment of an OpenAPI 3.1 document: `paths`, and the
`components` they point to. Merge it into your own:

```ts
import { openApi } from 'brace-auth';

const fragment = openApi({ prefix: '/auth', links: { magic: true }, signUp: true, apiKeys: true });

const document = {
  openapi: '3.1.0',
  info: { title: 'My App', version: '1.0.0' },
  paths: { ...myPaths, ...fragment.paths },
  components: {
    schemas: { ...mySchemas, ...fragment.components.schemas },
    securitySchemes: { ...fragment.components.securitySchemes },
  },
};
```

Say which routes your app has, as you said to the routers, so the fragment lists those and no others:

| Option | Default | |
| --- | --- | --- |
| `prefix` | `/auth` | Where the routers are mounted |
| `tag` | `Auth` | The tag of every operation |
| `passwordLogin` | `true` | As in `createAuth` |
| `links` | `false` | `true`, or `{ magic, codes }` |
| `signUp` | `false` | `true`, or `{ verify }` |
| `changeEmail` | `false` | As in `createAuth` |
| `deleteAccount` | `false` | `mayDeleteAccount` is given |
| `apiKeys` | `false` | As in `createAuth` |
| `passkeys`, `providers` | `false` | `createPasskeys` and `createOAuth` are mounted |
| `cookie` | | The name of the session cookie; without it the fragment describes a bearer token |

Every schema's name starts with `Auth`, so they do not meet your own. `AuthUser` is `{ id, email }` and allows more;
add your own columns to it if you want them described.
