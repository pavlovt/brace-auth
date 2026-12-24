# brace-auth

Sign-in for [Hono](https://hono.dev) apps on SQLite: passwords, two-factor login, invites, password reset, magic
links, passkeys and sign-in with providers. Your app keeps its roles, permissions and mail; the library keeps the
accounts, sessions and the checks.

Extracted from [brace-cms](https://github.com/pavlovt/brace-cms), whose admin signs in with it. MIT.

- **Passwords** with scrypt, a lock after five failures, and limits per address.
- **Two-factor** with an authenticator app (TOTP), QR code and ten backup codes.
- **Invites, password reset and magic links** as hashed, single-use tokens.
- **Passkeys** as a second factor or on their own (WebAuthn, through `@simplewebauthn/server`).
- **Providers** (Google, Microsoft, GitHub, Apple, any OIDC) with PKCE and a nonce, through `oauth4webapi`.
- **Any SQLite**: `node:sqlite` or better-sqlite3, through a three-method interface.

## Install

```sh
npm install brace-auth hono
# only for what you use
npm install @simplewebauthn/server oauth4webapi
```

Node 22 or later with `node:sqlite`, or any Node 20+ with better-sqlite3. ESM only.

## A few lines of Hono

```ts
import { DatabaseSync } from 'node:sqlite';
import { Hono } from 'hono';
import { bearer, createTables } from 'brace-auth';
import { createAuth } from 'brace-auth/hono';

const db = new DatabaseSync('app.db');
db.exec('PRAGMA foreign_keys = ON');
createTables(db);

const auth = createAuth(db, {
  issuer: 'My App',
  me: () => ({}),
  newAccount: () => ({}),
});

const app = new Hono();
app.route('/auth', auth.routes);
app.get('/private', (c) => {
  const user = auth.userForToken(bearer(c.req.header('authorization')) ?? '');
  return user ? c.json({ hello: user.email }) : c.json({ error: 'unauthorized' }, 401);
});

export default app;
```

`POST /auth/setup` makes the first user, `POST /auth/login` returns `{ token, user }`, and the token goes in an
`Authorization: Bearer` header.

## What the app decides

| Option | Purpose |
| --- | --- |
| `newAccount(how)` | The columns of a new account, or `null` to refuse it. `how` is `{ via: 'setup' }`, `{ via: 'invite', data }` or `{ via: 'provider', provider }`. It runs when the row is made, so a column default can't slip in. This is where roles come from. |
| `columns` | Columns of `users` that are the app's own, such as `['role']`, read into every user. |
| `me(user)` | What to add to `GET /me`. |
| `links` | Emailed reset and magic links: `{ tokens, magic, url(kind, token), send(to, subject, text) }`. Without it there are none. |
| `onEvent(c, event)` | Every sign-in, failure and change, for the app's audit log. |
| `external(request)` | Who a request is from when something else knows, such as a login proxy. |
| `session` | How the token travels: a bearer token, or `cookieSession()` for an `HttpOnly` cookie with a cross-site check. |
| `twoFactorRequired()` | Whether every user has to turn on two-factor login. |
| `providers`, `passkeys`, `status` | What the login page offers, from `GET /status`. |

Roles, permissions, workspaces, the audit log's storage and the mail transport stay in the app. An invite carries
opaque JSON `data` (brace-cms stores `{ role }`); `newAccount` gets it back when the invite is accepted.

## Entry points

**`brace-auth`**: `hashPassword`, `verifyPassword`, `hashToken`, `totp`, `base32`, `bearer`, `emailSchema`,
`passwordSchema`, `createLimiter`, `qrSvg`, `createTables`, `createTokens`, `createInvites`, `createTwoFactor`, the
provider client (`libraryClient`, `appleClientSecret`) and the WebAuthn client (`libraryWebAuthn`), and the types
`Db`, `SqlValue`, `Realm` and `userRealm`.

**`brace-auth/hono`**: `createAuth`, `createPasskeys` and `createOAuth`, each returning Hono `routes`.

The tests in `test/` show each of them in use.

## Database

The library talks to SQLite through `Db`: `prepare(sql)` giving `run`, `get` and `all`, and `exec(sql)`. Both
`node:sqlite`'s `DatabaseSync` and better-sqlite3's `Database` fit, and the library never imports either. It never
binds a boolean, which better-sqlite3 refuses.

`createTables(db)` makes `users`, `sessions`, `invites`, `auth_tokens`, `auth_flows`, `identities` and `passkeys`.
Add your own columns with `ALTER TABLE users ADD COLUMN`. See [DESIGN.md](DESIGN.md).

## Documentation

Guides, recipes and the full API are at <https://pavlovt.github.io/brace-auth/>. The same pages are in [docs/](docs/index.md).

## Status

0.3.0. The API is what brace-cms needs today, with cookie sessions for browser apps; see [ROADMAP.md](ROADMAP.md) for what comes next.
