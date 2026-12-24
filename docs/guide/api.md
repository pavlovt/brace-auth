# API

Every export of the package and every route it adds. There are two entry points:

- `brace-auth` has the parts that need no Hono: passwords, tokens, two-factor, invites, the tables.
- `brace-auth/hono` has the routers: `createAuth`, `createPasskeys` and `createOAuth`.

Both are ESM only. The types are exported too; this page names the values.

## `brace-auth/hono`

### `createAuth`

`createAuth<U>(db, options)` makes the router for logging in, setup, invites, two-factor, reset links and magic
links, and gives back `{ routes, … }`. `U` is your account type: `{ id, email }` and the [`columns`](hooks.md#columns)
you named. Every option is described in [Hooks](hooks.md).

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
| `links` | | `{ tokens, magic, url, send }`, for reset links and magic links |
| `addressOf(c)` | | The client's address, for limits |
| `onEvent(c, event)` | | The audit hook |
| `session` | | How the token travels: `bearerSession` (the default) or `cookieSession()`; see [Sessions](sessions.md#cookie-sessions) |

What it gives back:

| Member | Does |
| --- | --- |
| `routes` | The Hono router; mount it with `app.route('/auth', auth.routes)` |
| `userForToken(token)` | The user of a session token, or `undefined` |
| `userOf(c)`, `tokenOf(c)` | The signed-in user of a request and its token, wherever the session keeps it |
| `session` | The session transport in use; ask `session.refuses?.(c)` in front of your own routes with cookies |
| `mustSetUpTwoFactor(userId)` | Two-factor is required and the user has not set it up |
| `accountById(id)`, `accountByEmail(email)` | An account as your app sees it, or `undefined` |
| `createAccount(email, passwordHash, how)` | Makes an account through `newAccount`; `null` when refused |
| `signIn(c, user, via, skipCode?)` | Ends a sign-in someone else vouched for: the code step if it is on, else a session |
| `ticketUser(ticket)` | The user a code-step ticket is for |
| `finishTicket(c, ticket, user, via)` | Ends the code step with something done elsewhere |
| `confirm(c, user, password)` | Asks a signed-in user for their password again; `null` when proved |
| `revokeOtherSessions(userId, currentToken?)` | Ends the account's other sessions and pending login tickets |
| `revokeTickets(userId)` | Drops any pending two-factor login tickets of the account |

### Sessions

| Export | |
| --- | --- |
| `bearerSession` | The default transport: the token in the answer, back in an `Authorization: Bearer` header |
| `cookieSession(options?)` | The token in an `HttpOnly` cookie, with a check against requests other sites start; see [Sessions](sessions.md#cookie-sessions) |

### `createPasskeys`

`createPasskeys(db, options)` gives `{ routes, enabled }`. The options are shown in [Passkeys](passkeys.md#adding-the-router).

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
| `createTokens(db)` | Single-use tokens: `issue`, `find`, `consume`, `revoke`; see [Invites and links](invites-and-links.md#tokens-on-their-own) |
| `lifetimes` | Minutes each kind of token lasts: `reset` 30, `magic` 15, `verify` 1440, `exchange` 2 |
| `createInvites(db, { days })` | `issue`, `find`, `get`, `list`, `revoke`; see [Invites and links](invites-and-links.md#invites) |

### Two-factor

| Export | |
| --- | --- |
| `createTwoFactor(db, realm)` | The logic without routes; see [Two-factor](two-factor.md#on-its-own) |
| `totp(secret, step)` | The six-digit code of RFC 6238 for a 30-second step |
| `base32(bytes)` | How an authenticator app takes a secret |
| `maxFailures`, `lockMinutes` | The login lock: 5 and 15 |
| `qrSvg(text)` | A QR code as SVG, or `null` when the text is too long |
| `qrMatrix(text)` | The same as a grid of booleans |
| `reedSolomon`, `formatBits`, `versionBits` | Parts of the QR encoder; exported for its tests |

### Database and limits

| Export | |
| --- | --- |
| `createTables(db)` | Makes every table with `IF NOT EXISTS`; see [Database](database.md) |
| `userRealm` | The realm of the `users` tables |
| `createLimiter({ max, windowMs })` | A limit in memory: `hit(key)` gives seconds to wait or 0, `blocked(key)`, `clear(key)` |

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
| `GET /status` | | `setupRequired`, and `providers`, `passkeys`, `passwordReset`, `magicLinks`, `outside` when they apply |
| `POST /setup` | | `201 { token, user }` for the first account; `409 setup_done` after |
| `POST /login` | | `{ token, user }` or `{ twoFactor: true, ticket }`; with cookie sessions every `token` is left out and a cookie is set |
| `POST /login/code` | ticket | `{ token, user }` |
| `POST /logout` | token | `204` |
| `GET /me` | token | `{ user, …me(user), twoFactor: { enabled, required } }` |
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
| `POST /oauth/:provider/start` | | `{ url, binding }` |
| `POST /oauth/:provider/callback` | | Apple only: sends the browser on to your page |
| `POST /oauth/:provider/finish` | | `{ token, user }`, `{ twoFactor, ticket }` or `{ linked: true }` |
| `GET /identities` | token | The providers linked to the user |
| `DELETE /identities/:provider` | token, password | `204`, or `409 last_sign_in` |

"token" is `Authorization: Bearer <token>`. "ticket" is the value from the password step, sent in the body.

## Errors

| Status | `error` | When |
| --- | --- | --- |
| 400 | `invalid` | The body failed its schema; `issues` says where |
| 400 | `invalid_code` | A wrong code when changing two-factor |
| 400 | `oauth_failed` | A provider flow failed |
| 401 | `unauthorized` | No token, or an unknown or expired one |
| 401 | `invalid_credentials` | A wrong password or an unknown email, which look the same |
| 401 | `invalid_code`, `login_expired` | A wrong code, or a ticket that ran out |
| 401 | `passkey_failed` | A passkey was not accepted |
| 403 | `refused`, `no_account` | `newAccount` returned `null` |
| 403 | `sign_in_again` | Passwordless accounts need a session under 10 minutes old for sensitive changes |
| 404 | `not_found` | An unknown invite, link or provider |
| 404 | `password_login_off` | `passwordLogin` is `false` |
| 409 | `setup_done`, `email_taken`, `already_enabled`, `not_enabled`, `no_setup`, `last_sign_in` | The state does not allow it |
| 429 | `too_many_attempts` | Locked or limited; `Retry-After` says for how many seconds |
