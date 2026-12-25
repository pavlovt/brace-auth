# Two-factor

A user can ask for a code from an authenticator app after the password. This page covers setting it up, logging in
with it, backup codes, and requiring it of everyone.

The routes are part of [`createAuth`](api.md#createauth); no option turns them on.

## Setting it up

All of these need the user's session token.

1. `POST /auth/two-factor/setup` makes a secret that is not yet in force, and answers
   `{ "secret": "…", "uri": "otpauth://…", "qr": "<svg …>" }`. Show the QR code, or the secret to type in. The
   `issuer` option is the name the app shows.
2. The user adds it to their authenticator app and sends a code and their password: `POST /auth/two-factor/enable` with
   `{ "code": "123456", "password": "…" }` (accounts without a password need a session under 10 minutes old instead). The answer is `{ "backupCodes": ["12345-67890", …] }`: ten codes, shown once, and any other sessions and pending login tickets of the account are ended.
3. `GET /auth/two-factor` says where it stands: `enabled`, `enabledAt`, how many backup codes are left, `required`,
   and the `setup` data again while it is not yet enabled.

Starting setup again before enabling replaces the secret. Once it is enabled, `setup` answers `409 already_enabled`.

## Logging in

With two-factor on, `POST /auth/login` checks the password and answers with a ticket instead of a token:

```json
{ "twoFactor": true, "ticket": "…" }
```

The second step is `POST /auth/login/code` with `{ "ticket": "…", "code": "123456" }`, which answers `{ token, user }`.
A ticket lasts 5 minutes and is kept in the database, by its hash, so the code step may reach another process than the password step did. Other ways
of signing in follow the same two steps: a [magic link](invites-and-links.md#magic-links), a reset through an invite,
and a [provider](providers.md) all ask for the code too. A passkey that checked the person already counts as two
factors, so [signing in with one](passkeys.md) skips it.

A code is accepted for its own 30-second step and the one either side, for phones with a clock that is a little off,
and each step works once.

## Backup codes

A backup code is ten digits, shown as `12345-67890`. Either form works in the `code` field. Each works once, and only
their hashes are stored.

With a code from the app, or one of the backup codes, a user can make new ones: `POST /auth/two-factor/backup-codes` with `{ "code": "…" }`. The old
ones stop working.

## Turning it off

`POST /auth/two-factor/disable` with a current code or a backup code, and the password (or a session under 10 minutes old for accounts without a password) ends it, forgets the secret and the backup codes, and revokes the account's other sessions and pending login tickets. It answers
`204`. An admin who has to reset someone who lost both the app and the codes can do it directly:

```ts
import { createTwoFactor, userRealm } from 'brace-auth';

await createTwoFactor(db, userRealm).reset(user.id);
await auth.revokeOtherSessions(user.id);   // if the sessions that are open should end too
```

## Requiring it

Pass `twoFactorRequired: () => boolean`. It is called when the user is asked about their two-factor state, and the
answer is shown as `required` in `GET /auth/me` and `GET /auth/two-factor`. Where it comes from is up to you, such as
a setting your admin can change.

Requiring it does not lock anyone out by itself. Use `await auth.mustSetUpTwoFactor(userId)` in your own routes to
send a user who has not set it up to do so first. It returns a promise, so without `await` it always looks true.

## Limits

The code step shares the login's lock: five failures for an email lock it until 15 minutes after the first of
them, and the answer is
`429 too_many_attempts` with a `Retry-After` header. A correct password does not clear the failures before the code
is given, so knowing the password does not buy more guesses at the code. The routes that change two-factor, which
take a code, count under the same lock.

## On its own

`createTwoFactor(db, realm)` is the same logic without the routes, for an account table of your own. A third
argument `{ key }` stores the secrets encrypted, as [`encryptionKey`](security.md#what-is-stored) does, and
`secret(id)` reads one back:

```ts
import { createTwoFactor, userRealm } from 'brace-auth';

const two = createTwoFactor(db, userRealm);
await two.ready();                        // once, at the start: see below
const secret = await two.begin(userId);   // a Buffer, stored but not in force
two.otpSetup(email, secret, 'My App');    // { secret, uri, qr }
await two.useCode(userId, '123456');      // 'app' | 'backup' | null
await two.turnOn(userId);
await two.newBackupCodes(userId);         // the ten codes, shown once
await two.enabled(userId);
await two.reset(userId);
```

`ready()` encrypts the secrets that were stored plain, when there is a key, and throws when the table has secrets
that the key cannot open. `createAuth` runs it for the users; for a realm of your own, run it once before the first
request.
