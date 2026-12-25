# API

Every export of the package and every route it adds. There are these entry points:

- `brace-auth` has the parts that need no Hono: passwords, tokens, two-factor, invites, API keys, the tables.
- `brace-auth/hono` has the routers: `createAuth`, `createPasskeys` and `createOAuth`.
- `brace-auth/client` has typed calls to the routes: `createClient`, `needsCode` and `AuthError`; see
  [Client and OpenAPI](client.md).
- `brace-auth/drizzle` has `fromDrizzle(drizzleDatabase)`, which makes a Drizzle database of SQLite, Postgres or
  MySQL one the library takes; and `brace-auth/drizzle/sqlite`, `brace-auth/drizzle/pg` and
  `brace-auth/drizzle/mysql` each have `authTables(userColumns?)`, the tables as a Drizzle schema. See
  [Database](database.md#with-drizzles-migrations).

All are ESM only. The types are exported too; this page names the values.

`db` is a `Database` wherever it appears: a SQLite connection, or a `Db` such as `fromDrizzle` gives. Everything
that reads or writes it returns a promise. Below, that is every member of what `createAuth` gives back except
`routes`, `session`, `tokenOf` and `apiKeys` (the store itself), and every method of the stores (`createTokens`,
`createInvites`, `createTickets`, `createTwoFactor`, `createApiKeys`, `databaseLimits`) except `otpSetup` of
`createTwoFactor`, which reads nothing.

## `brace-auth/hono`

### `createAuth`

`createAuth<U>(db, options)` makes the router for logging in, setup, signing up, invites, two-factor, emailed links,
sessions and the account page, and gives back `{ routes, … }`. `U` is your account type: `{ id, email }` and the [`columns`](hooks.md#columns)
you named. Every option is described in [Hooks](hooks.md), and the parts of `links` in
[Invites and links](invites-and-links.md#password-reset-and-magic-links).

| Option | Required | |
| --- | --- | --- |
| `issuer` | yes | The name an authenticator app shows |
| `me(user)` | yes | What `GET /me` adds |
| `newAccount(how)` | yes | The columns of a new account, or `null` to refuse |
| `columns` | | Your own columns of `users` |
| `twoFactorRequired()` | | Whether everyone must use two-factor |
| `passwordLogin` | | `true` unless you turn it off |
| `providers`, `passkeys`, `status` | | Extra keys for `GET /status` |
| `external(request)` | | A login that happened outside |
| `links` | | `{ tokens, magic, codes, url, send, compose, onError }`, for reset links, magic links, sign-in codes, and verifying a sign-up or a new email |
| `addressOf(c)` | | The client's address, for limits |
| `onEvent(c, event)` | | The audit hook |
| `session` | | How the token travels: `bearerSession` (the default) or `cookieSession()`; see [Sessions](sessions.md#cookie-sessions) |
| `sessions` | | `{ days, renew }`: how long a session lasts; see [Sessions](sessions.md#how-long-a-session-lasts) |
| `limits` | | Where the limits are kept: `memoryLimits` (the default) or `databaseLimits(db)` |
| `encryptionKey` | | Encrypts the authenticator secrets; see [Security](security.md#what-is-stored) |
| `checkPassword(password, { email })` | | What is wrong with a new password, or `null`; `breachedPassword()` is one |
| `signUp` | | `true` or `{ verify, honeypot }`; see [Accounts](accounts.md#signing-up) |
| `changeEmail` | | `true` adds `POST /email`, confirmed by a link to the new address |
| `mayDeleteAccount(user)` | | Whether a user may delete their own account |
| `apiKeys` | | `true` adds the `/api-keys` routes |

What it gives back:

| Member | Does |
| --- | --- |
| `routes` | The Hono router; mount it with `app.route('/auth', auth.routes)` |
| `ready` | A promise: settled when the database has every column the library needs and the stored authenticator secrets fit the `encryptionKey`; refused with the reason otherwise |
| `userForToken(token)` | The user of a session token, or `undefined` |
| `userOf(c)`, `tokenOf(c)` | The signed-in user of a request and its token, wherever the session keeps it |
| `session` | The session transport in use; ask `session.refuses?.(c)` in front of your own routes with cookies |
| `mustSetUpTwoFactor(userId)` | Two-factor is required and the user has not set it up |
| `accountById(id)`, `accountByEmail(email)` | An account as your app sees it, or `undefined` |
| `createAccount(email, passwordHash, how)` | Makes an account through `newAccount` and gives `{ account, values }`, the account and the columns `newAccount` returned; `null` when refused |
| `signIn(c, user, via, skipCode?)` | Ends a sign-in someone else vouched for: the code step if it is on, else a session |
| `ticketUser(ticket)` | The user a code-step ticket is for |
| `finishTicket(c, ticket, user, via)` | Ends the code step with something done elsewhere |
| `confirm(c, user, password)` | Asks a signed-in user for their password again; `null` when proved |
| `revokeOtherSessions(userId, currentToken?)` | Ends the account's other sessions and pending login tickets |
| `revokeTickets(userId)` | Drops any pending two-factor login tickets of the account |
| `sessionOf(c)` | The session of a request: its id, its times and `impersonatedBy` |
| `sessions(userId)`, `revokeSession(id, userId?)` | The open sessions of an account, and ending one |
| `apiKeys`, `userForApiKey(key)` | The key store, and the user of a key; see [API keys](api-keys.md) |
| `ban(userId, reason?)`, `unban(userId)`, `banned(userId)` | Shutting an account out; see [Admin](admin.md#banning) |
| `impersonate(c, admin, userId, { minutes })` | A short session as another user; see [Admin](admin.md#signing-in-as-a-user) |
| `removeAccount(userId)` | Deletes an account and everything of it the library keeps |

### Sessions and emails

| Export | |
| --- | --- |
| `defaultMail(mail)` | The `{ subject, text }` of an email as the library words it; see [`links.compose`](hooks.md#linkscomposemail) |
| `bearerSession` | The default transport: the token in the answer, back in an `Authorization: Bearer` header |
| `cookieSession(options?)` | The token in an `HttpOnly` cookie, with a check against requests other sites start; see [Sessions](sessions.md#cookie-sessions) |

### `createPasskeys`

`createPasskeys(db, options)` gives `{ routes, enabled }`. The options are shown in [Passkeys](passkeys.md#adding-the-router);
`limits` is as in `createAuth`, and `session` is the transport of `createAuth`: pass `session: auth.session` with
cookie sessions.

### `createOAuth`

`createOAuth<U>(db, options)` gives `{ routes, list, flows, client }`. The options are `auth`, `providers`, `urls`,
`onEvent` and `onError`; see [Providers](providers.md#setup). `list()` gives `[{ name, label }]`.

## `brace-auth`

### Passwords and tokens

| Export | |
| --- | --- |
| `hashPassword(password)` | A `scrypt$salt$hash` string, async |
| `verifyPassword(password, stored)` | Async, constant time |
| `hashToken(token)` | The SHA-256 hex that tokens are stored as |
| `bearer(header)` | The token out of an `Authorization: Bearer …` header, or `undefined` |
| `emailSchema`, `passwordSchema` | [valibot](https://valibot.dev) schemas: a trimmed, lowercased email; 8 to 200 characters |
| `breachedPassword(options?)` | A `checkPassword` that asks Have I Been Pwned; see [Accounts](accounts.md#checking-passwords) |
| `secretBox(secret, purpose?)` | `seal(buffer)` and `open(text)` with AES-256-GCM and a key made from your secret; what encrypts the authenticator secrets |
| `createApiKeys(db)` | The store of [API keys](api-keys.md#making-them-yourself): `issue`, `verify`, `list`, `revoke`, `revokeAll` |
| `createTokens(db)` | Single-use tokens: `issue`, `find`, `consume`, `revoke`; see [Invites and links](invites-and-links.md#tokens-on-their-own) |
| `lifetimes` | Minutes each kind of token lasts: `reset` 30, `magic` 15, `verify` 1440, `exchange` 2 |
| `createInvites(db, { days }?)` | `issue`, `find`, `get`, `list`, `revoke`, `use`; an invite lasts 7 days unless `days` says otherwise; see [Invites and links](invites-and-links.md#invites) |
| `createTickets(db)` | What a login keeps between two steps, in `auth_tickets`: `keep(kind, subjectId, email, minutes, value?)`, `find(kind, value)`, `take(kind, value)`, `revoke(kind, subjectId)` |

### Two-factor

| Export | |
| --- | --- |
| `createTwoFactor(db, realm, { key }?)` | The logic without routes; see [Two-factor](two-factor.md#on-its-own) |
| `totp(secret, step)` | The six-digit code of RFC 6238 for a 30-second step |
| `base32(bytes)` | How an authenticator app takes a secret |
| `maxFailures`, `lockMinutes` | The login lock: 5 and 15 |
| `qrSvg(text)` | A QR code as SVG, or `null` when the text is too long |
| `qrMatrix(text)` | The same as a grid of booleans |
| `reedSolomon`, `formatBits`, `versionBits` | Parts of the QR encoder; exported for its tests |

### Database and limits

| Export | |
| --- | --- |
| `sqlite(connection)` | The `Db` of a `node:sqlite` or better-sqlite3 connection. The makers call it for you when given a connection |
| `createTables(db)` | Makes every table with `IF NOT EXISTS`, in the dialect of the database, and upgrades the ones of an earlier version; see [Database](database.md) |
| `tables`, `tableStatements(dialect)`, `columnType(dialect, kind)` | The tables as data, the `CREATE` statements of a dialect as text, and the type of one kind of column |
| `upgradeTables(db)`, `missingColumns(db)` | Adds the columns an earlier version lacks, and names them; see [Migrations](database.md#migrations) |
| `userRealm` | The realm of the `users` tables |
| `createLimiter({ max, windowMs })` | A limit in memory: `hit(key)` gives seconds to wait or 0, `blocked(key)`, `undo(key)`, `clear(key)` |
| `memoryLimits`, `databaseLimits(db)` | What `limits` takes: every limit in memory, or in the `auth_limits` table; see [Security](security.md#what-is-limited) |
| `openApi(options?)` | The routes as a fragment of an OpenAPI 3.1 document; see [Client and OpenAPI](client.md#openapi) |

### Providers and passkeys

| Export | |
| --- | --- |
| `labelOf(name, provider)` | The name a button shows |
| `issuerOf(provider)` | The OIDC issuer address of a provider, or `null` |
| `appleClientSecret(provider, now?)` | The signed secret Apple wants in place of a fixed one |
| `libraryClient()` | The `oauth4webapi` client used by default |
| `libraryWebAuthn()` | The `@simplewebauthn/server` wrapper used by default |

Pass your own `client` to `createOAuth` and `webauthn` to `createPasskeys` to replace either, such as in a test.

## Routes

All are relative to where you mounted the router. Bodies and answers are JSON. A failure is `{ "error": "…" }`.

### `createAuth`

| Route | Needs | Answers |
| --- | --- | --- |
| `GET /status` | | `setupRequired`, and `providers`, `passkeys`, `passwordReset`, `magicLinks`, `emailCodes`, `signUp` when they apply; `outside` and `passwordLogin` when `external` is given; then the keys of `status` |
| `POST /setup` | | `201 { token, user }` for the first account; `409 setup_done` after |
| `POST /login` | | `{ token, user }` or `{ twoFactor: true, ticket }`; with cookie sessions every `token` is left out and a cookie is set |
| `POST /login/code` | ticket | `{ token, user }` |
| `POST /logout` | | `204`; ends the session of the token, when one is sent |
| `GET /me` | token | `{ user, …me(user), twoFactor: { enabled, required } }`, with `impersonatedBy` in such a session, or `outside: true` for a user that `external` named |
| `GET /two-factor` | token | The state and any setup in progress |
| `POST /two-factor/setup` | token | `{ secret, uri, qr }` |
| `POST /two-factor/enable` | token, code, password | `{ backupCodes }` |
| `POST /two-factor/backup-codes` | token, code | `{ backupCodes }` |
| `POST /two-factor/disable` | token, code, password | `204` |
| `GET /invite/:token` | | `{ email, reset, …data }` |
| `POST /invite/:token` | | `201 { token, user }`, `200` for a reset, or `{ twoFactor, ticket }` |
| `POST /password-reset` | | `202 { ok }` |
| `POST /password-reset/confirm` | | `{ ok }` |
| `POST /magic-link` | | `202 { ok }` |
| `POST /magic-link/confirm` | | `{ token, user }` or `{ twoFactor, ticket }` |
| `POST /email-code` | | `202 { ok }` |
| `POST /email-code/confirm` | | `{ token, user }` or `{ twoFactor, ticket }` |
| `POST /signup` | | `202 { ok }` with verification, else `201 { token, user }` |
| `POST /signup/confirm` | token of the link, password | `201 { token, user }` |
| `POST /password` | token, password | `204` |
| `POST /email` | token, password | `202 { ok }` |
| `POST /email/confirm` | | `{ ok, user }` |
| `POST /account/delete` | token, password | `204` |
| `GET /sessions` | token | The user's open sessions |
| `DELETE /sessions` | token | `204`; ends the others |
| `DELETE /sessions/:id` | token | `204` |
| `GET /api-keys` | token | The user's API keys |
| `POST /api-keys` | token, password | `201` with `key`, shown once |
| `DELETE /api-keys/:id` | token | `204` |

### `createPasskeys`

| Route | Needs | Answers |
| --- | --- | --- |
| `POST /passkeys/options` | token | Options for `navigator.credentials.create()` |
| `POST /passkeys` | token, password | `201 { id, name }` |
| `GET /passkeys` | token | The user's passkeys |
| `DELETE /passkeys/:id` | token, password | `204` |
| `POST /passkey/options` | | Options for `navigator.credentials.get()` |
| `POST /passkey/login` | | `{ token, user }` |
| `POST /passkey/second/options` | ticket | Options for the code step |
| `POST /passkey/second` | ticket | `{ token, user }` |

### `createOAuth`

| Route | Needs | Answers |
| --- | --- | --- |
| `POST /oauth/:provider/start` | token, when the body has `link: true` | `{ url, binding }`; `502 oauth_unavailable` when the provider cannot be reached |
| `POST /oauth/:provider/callback` | | Apple only: sends the browser on to your page |
| `POST /oauth/:provider/finish` | | `{ token, user }`, `{ twoFactor, ticket }` or `{ linked: true }` |
| `GET /identities` | token | The providers linked to the user |
| `DELETE /identities/:provider` | token, password | `204`, or `409 last_sign_in` |

"token" is `Authorization: Bearer <token>`, or the session cookie with [`cookieSession()`](sessions.md#cookie-sessions).
"ticket" is the value from the password step, sent in the body.

## Errors

| Status | `error` | When |
| --- | --- | --- |
| 400 | `invalid` | The body failed its schema, or `checkPassword` refused the password; `issues` says where. A bad `callbackUrl` at a provider's `finish` has no `issues` |
| 400 | `invalid_code` | A wrong code when changing two-factor |
| 400 | `oauth_failed` | A provider flow failed |
| 401 | `unauthorized` | No token, or an unknown or expired one |
| 401 | `invalid_credentials` | A wrong password or an unknown email, which look the same |
| 401 | `invalid_code`, `login_expired` | A wrong code, or a ticket that ran out |
| 400, 401 | `passkey_failed` | A passkey was not accepted: `400` when adding one, `401` when signing in |
| 403 | `refused`, `no_account` | `newAccount` or `mayDeleteAccount` said no, or a honeypot was filled at a sign-up without verification |
| 403 | `cross_site` | With cookie sessions: a request that another site started |
| 403 | `banned` | The account is banned; told only after the right password or link |
| 403 | `impersonating` | An admin signed in as the user tried something only the user may do; see [Admin](admin.md#signing-in-as-a-user) |
| 403 | `sign_in_again` | Passwordless accounts need a session under 10 minutes old for sensitive changes |
| 404 | `not_found` | An unknown invite, link, provider, session, API key or passkey, or magic links when they are off |
| 404 | `password_login_off` | `passwordLogin` is `false` |
| 409 | `setup_required` | Signing up before the first account was made at `/setup` |
| 409 | `setup_done`, `email_taken`, `already_enabled`, `not_enabled`, `no_setup`, `last_sign_in` | The state does not allow it |
| 429 | `too_many_attempts` | Locked or limited; the `Retry-After` header and `retryAfter` in the body say for how many seconds |
| 502 | `oauth_unavailable` | A provider flow could not be started, such as when the provider cannot be reached |
