# brace-auth

Sign-in for [Hono](https://hono.dev) apps on SQLite, Postgres or MySQL: passwords, sign-up, two-factor login, invites, password reset,
magic links, passkeys, sign-in with providers and API keys. Your app keeps its roles, permissions and mail; the library keeps the
accounts, sessions and the checks.

Extracted from [brace-cms](https://github.com/pavlovt/brace-cms), whose admin signs in with it. MIT.

- **Passwords** with scrypt, a lock after five failures, limits per address that processes can share, and an
  optional check against known breaches.
- **Sign-up** with email verification and a honeypot, off until you turn it on.
- **Two-factor** with an authenticator app (TOTP), QR code and ten backup codes.
- **Invites, password reset, magic links and sign-in codes** as hashed, single-use tokens.
- **The account page**: change the password or the email, list and end sessions, delete the account.
- **API keys**, and for admins: ban, end sessions, sign in as a user.
- **A typed client** (`brace-auth/client`) and an OpenAPI fragment of the routes.
- **Passkeys** as a second factor or on their own (WebAuthn, through `@simplewebauthn/server`).
- **Providers** (Google, Microsoft, GitHub, Apple, any OIDC) with PKCE and a nonce, through `oauth4webapi`.
- **SQLite, Postgres or MySQL**: a `node:sqlite` or better-sqlite3 connection as it is, or any
  [Drizzle](https://orm.drizzle.team) database, with the tables as a Drizzle schema for your own migrations.

## Install

```sh
npm install brace-auth hono
# only for what you use
npm install @simplewebauthn/server oauth4webapi drizzle-orm@rc
```

Node 22.13 or later with `node:sqlite`, or any Node 20+ with better-sqlite3 or a Drizzle database. Drizzle is 1.0,
from rc.6, which npm has under the tag `rc`. ESM only.

## A few lines of Hono

```ts
import { DatabaseSync } from 'node:sqlite';
import { Hono } from 'hono';
import { bearer, createTables } from 'brace-auth';
import { createAuth } from 'brace-auth/hono';

const db = new DatabaseSync('app.db');
db.exec('PRAGMA foreign_keys = ON');
await createTables(db);

const auth = createAuth(db, {
  issuer: 'My App',
  me: () => ({}),
  newAccount: () => ({}),
});

const app = new Hono();
app.route('/auth', auth.routes);
app.get('/private', async (c) => {
  const user = await auth.userForToken(bearer(c.req.header('authorization')) ?? '');
  return user ? c.json({ hello: user.email }) : c.json({ error: 'unauthorized' }, 401);
});

export default app;
```

`POST /auth/setup` makes the first user, `POST /auth/login` returns `{ token, user }`, and the token goes in an
`Authorization: Bearer` header.

Everything that touches the database returns a promise, whichever database it is.

## What the app decides

| Option | Purpose |
| --- | --- |
| `issuer` | The name an authenticator app shows. Required, as `me` and `newAccount` are. |
| `newAccount(how)` | The columns of a new account, or `null` to refuse it. `how` is `{ via: 'setup' }`, `{ via: 'invite', data }`, `{ via: 'provider', provider }` or `{ via: 'signup' }`. It runs when the row is made, so a column default can't slip in. This is where roles come from. |
| `columns` | Columns of `users` that are the app's own, such as `['role']`, read into every user. |
| `me(user)` | What to add to `GET /me`. |
| `links` | Emailed links: password reset, magic links, sign-in codes, and the links that verify a sign-up or a new email address. `{ tokens, magic, codes, url(kind, token), send(to, subject, text), compose(mail), onError }`. Without it there are none. |
| `addressOf(c)` | The client's address, for the limits per address. Without it only the limits per email apply. |
| `onEvent(c, event)` | Every try at a sign-in, every sign-in and every change, for the app's audit log. |
| `external(request)` | Who a request is from when something else knows, such as a login proxy. |
| `session` | How the token travels: a bearer token, or `cookieSession()` of `brace-auth/hono` for an `HttpOnly` cookie with a cross-site check. |
| `sessions` | How long a session lasts, and whether using it renews it. |
| `signUp`, `changeEmail`, `mayDeleteAccount(user)`, `apiKeys` | Sign-up, changing the email, deleting one's own account and the routes for API keys; each is off without it. |
| `checkPassword(password)` | What is wrong with a new password; `breachedPassword()` asks Have I Been Pwned. |
| `limits` | Where the limits are kept: memory, or `databaseLimits(db)` to share them. |
| `encryptionKey` | Stores the authenticator secrets encrypted. |
| `twoFactorRequired()` | Whether every user has to turn on two-factor login. |
| `passwordLogin` | `false` turns signing in with a password off, for an app with only providers or `external`. |
| `providers`, `passkeys`, `status` | What the login page offers, from `GET /status`. |

Roles, permissions, workspaces, the audit log's storage and the mail transport stay in the app. An invite carries
opaque JSON `data` (brace-cms stores `{ role }`); `newAccount` gets it back when the invite is accepted.

## Entry points

**`brace-auth`**: `hashPassword`, `verifyPassword`, `hashToken`, `totp`, `base32`, `bearer`, `emailSchema`,
`passwordSchema`, `breachedPassword`, `secretBox`, `createLimiter`, `memoryLimits`, `databaseLimits`, `qrSvg`,
`createTables`, `upgradeTables`, `missingColumns`, `tables`, `tableStatements`, `sqlite`, `createTokens`,
`createInvites`, `createTickets`, `createTwoFactor`, `createApiKeys`, `openApi`, `userRealm`, the provider client
(`libraryClient`, `appleClientSecret`) and the WebAuthn client (`libraryWebAuthn`), and the types `Database`, `Db`,
`SqlValue` and `Realm`. [API](docs/guide/api.md) has them all.

**`brace-auth/hono`**: `createAuth`, `createPasskeys` and `createOAuth`, each returning Hono `routes`, and
`cookieSession`, `bearerSession` and `defaultMail`.

**`brace-auth/client`**: `createClient`, typed calls to the routes for a browser app or another server.

**`brace-auth/drizzle`**: `fromDrizzle`, which makes a Drizzle database one the library takes.
**`brace-auth/drizzle/sqlite`**, **`/pg`** and **`/mysql`**: `authTables`, the library's tables as a Drizzle schema.

The tests in `test/` show each of them in use.

## Database

A SQLite connection is given as it is: `node:sqlite`'s `DatabaseSync` and better-sqlite3's `Database` both fit, and
the library never imports either. Postgres and MySQL come through Drizzle:

```ts
import { drizzle } from 'drizzle-orm/node-postgres';
import { fromDrizzle } from 'brace-auth/drizzle';

const db = fromDrizzle(drizzle(process.env.DATABASE_URL!));
await createTables(db);
const auth = createAuth(db, { /* … */ });
```

The library's statements are plain SQL, written once for the three dialects and run through your connection or
pool. Drizzle is only how they get there, and an optional peer dependency.

`await createTables(db)` makes `users`, `sessions`, `invites`, `auth_tokens`, `auth_tickets`, `auth_flows`,
`identities`, `passkeys`, `auth_api_keys` and `auth_limits` in the dialect of the database, and adds the columns that
tables of an earlier version lack. An app that keeps its schema with Drizzle takes the tables from
`brace-auth/drizzle/pg` (or `/sqlite`, `/mysql`) and lets drizzle-kit make them. See
[Database](docs/guide/database.md) and [DESIGN.md](DESIGN.md).

## Documentation

Guides, recipes and the full API are at <https://pavlovt.github.io/brace-auth/>. The same pages are in [docs/](docs/index.md).

Choosing a library? [brace-auth and better-auth](docs/guide/comparison.md) says where the two differ and which
fits which project.

## Status

0.6.0. It began as what brace-cms needs, and now has what a public app needs too: sign-up, the account page, API
keys, a client, and Postgres and MySQL beside SQLite. 0.5 made every call that touches the database asynchronous:
see [Migrations](docs/guide/database.md#migrations) for upgrading from 0.4 or 0.5, and [ROADMAP.md](ROADMAP.md) for what
comes next.
