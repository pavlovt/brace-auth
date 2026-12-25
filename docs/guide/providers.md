# Providers

People can sign in with Google, Microsoft, GitHub, Apple or any OpenID Connect provider. This page covers the setup,
the flow, and how an account is matched or made.

The protocol itself, with PKCE, state and nonce checks and ID token signatures, is done by `oauth4webapi`, an
optional package that is loaded when a provider is used:

```sh
npm install oauth4webapi
```

## Setup

```ts
import { createAuth, createOAuth } from 'brace-auth/hono';

const providers = {
  google: { type: 'google', clientId: '…', clientSecret: '…' },
  work: { type: 'oidc', issuer: 'https://sso.example.com', clientId: '…', clientSecret: '…', label: 'Company login' },
} as const;

const auth = createAuth(db, {
  providers: [{ name: 'google', label: 'Google' }, { name: 'work', label: 'Company login' }],
  // …
});

const oauth = createOAuth(db, {
  auth,
  providers,
  urls: {
    page: (name) => `https://app.example.com/login/oauth/${name}/callback`,
    api: (name) => `https://app.example.com/api/auth/oauth/${name}/callback`,
  },
  onEvent: (c, event) => audit(c, event),
  onError: (message, error) => console.error(message, error),
});

app.route('/auth', oauth.routes);
```

`providers` of `createAuth` is what `GET /auth/status` lists for the login page. `createAuth` comes first, so
write the list out as above, or make it from the same object with `labelOf` of `brace-auth`:
`Object.entries(providers).map(([name, provider]) => ({ name, label: labelOf(name, provider) }))`. `oauth.list()`
gives the same list afterwards.

The key of a provider is its name in URLs. The types:

| `type` | Needs |
| --- | --- |
| `google`, `github` | `clientId`, `clientSecret` |
| `microsoft` | `clientId`, `clientSecret`, `tenant` (the tenant id or domain: `common`, `organizations` and `consumers` do not work, because they have no one issuer) |
| `apple` | `clientId`, `teamId`, `keyId`, `privateKey`. The client secret is made from the key, as Apple asks. |
| `oidc` | `issuer`, `clientId`, `clientSecret`, and an optional `label` |

Register the redirect address with the provider: `urls.page(name)`, which is the page of your app that finishes the
sign-in, or for Apple `urls.api(name)`, which Apple posts to. Without `urls`, `start`, `callback` and `finish` answer
`404`.

## The flow

1. The login page calls `POST /auth/oauth/<name>/start` and gets `{ url, binding }`. It keeps `binding` for this
   browser, in a cookie, and sends the browser to `url`.
2. The provider sends the browser back to `urls.page(name)` with `code` and `state`. For Apple it posts to `urls.api(name)`,
   which redirects to the page with the same values.
3. The page calls `POST /auth/oauth/<name>/finish` with `{ "callbackUrl": "<the address it was opened at>", "binding": "…" }`.
   The answer is `{ token, user }`, or the code step if the user has [two-factor](two-factor.md) on.

The flow is kept for 10 minutes and used once. It is tied to the browser that began it by the `binding`, so a link that
someone else started cannot sign you in as them. A flow that fails at `finish` answers `400 oauth_failed`, or
`400 invalid` when `callbackUrl` is not an address. A `start` that cannot reach the provider answers
`502 oauth_unavailable`.

## Matching and making accounts

After the provider says who the person is, in this order:

1. If the provider's own id was linked to an account before, that account.
2. Otherwise, if the provider gives an email that it vouches for, the account with that email.
3. Otherwise a new account, if your [`newAccount`](hooks.md#newaccounthow) accepts `{ via: 'provider', provider }`
   and the email is vouched for. If it returns `null`, or there is no vouched email, the answer is `403 no_account`.

An email is vouched for when the provider says it is verified. Microsoft's email claim is whatever the account says,
so it counts only for a `microsoft` provider with `trustEmail: true`, which is for a tenant you control. This matters:
matching an account by an unverified email lets anyone who can register that email at a provider take over the
account.

An account made this way has no password. It can add one later through a reset, or with
[`POST /auth/password`](accounts.md#changing-the-password) from a session under 10 minutes old.

## Linking and unlinking

A signed-in user adds a provider to their own account by calling `start` with `{ "link": true }`. The `finish` then
links instead of signing in, and answers `{ linked: true }`.

- `GET /auth/identities` lists the providers linked to the user.
- `DELETE /auth/identities/<provider>` with `{ "password": "…" }` (or a session under 10 minutes old for accounts without a password) unlinks one and revokes the account's other sessions and pending login tickets. It answers `409 last_sign_in` when the account has no password and
  this is its only provider.

## Events

`onEvent` is told `auth.identity_linked`, `auth.identity_unlinked`, `user.join` (an account was made, with the columns
your `newAccount` gave and the `provider`), and `auth.login_failed` with the reason `no_account`.
