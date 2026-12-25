# Passkeys

A passkey is a key pair kept by the person's device. The site keeps the public half. This page covers adding the
router, registering a passkey, signing in with one, and using one as the second step.

The protocol checks are done by `@simplewebauthn/server`, an optional package that is loaded the first time a passkey
is used:

```sh
npm install @simplewebauthn/server
```

A passkey that asks for the person's PIN or finger is two factors in one, so signing in with one skips the code of
[two-factor login](two-factor.md). Browsers only allow passkeys on `https`, and on `localhost`.

## Adding the router

`createPasskeys` takes the pieces of `createAuth` it needs, so the two share sessions:

```ts
import { createAuth, createPasskeys } from 'brace-auth/hono';
import { userRealm } from 'brace-auth';

const auth = createAuth(db, { passkeys: true, /* … */ });

const passkeys = createPasskeys(db, {
  settings: { rpId: 'app.example.com', rpName: 'My App', origins: ['https://app.example.com'] },
  realm: userRealm,
  personById: (id) => auth.accountById(id),
  sessionUser: (token) => auth.userForToken(token),
  startSession: (c, user, via) => auth.signIn(c, user, via, true),
  ticketUser: (ticket) => auth.ticketUser(ticket),
  finishTicket: (c, ticket, user, via) => auth.finishTicket(c, ticket, user, via),
  confirm: (c, user, password) => auth.confirm(c, user, password),
  revokeTickets: (id) => auth.revokeTickets(id),
  addressOf: (c) => c.req.header('x-forwarded-for') ?? null,
  onEvent: (c, event) => audit(c, event),
  session: auth.session,   // needed with cookie sessions
  // limits: the same store you gave createAuth, if you gave one
});

app.route('/auth', auth.routes);
app.route('/auth', passkeys.routes);
```

- `rpId` is the domain a passkey is tied to, and `origins` are the page addresses allowed to use it. A passkey made
  for one `rpId` does not work for another.
- Without `settings`, `passkeys.routes` is empty and `passkeys.enabled` is `false`.
- Passing `passkeys: true` to `createAuth` only makes `GET /auth/status` say so, for your login page.
- `startSession` is the sign-in a passkey ends in. The example passes `true` to `auth.signIn` so it skips the code step: a passkey already checked the person.
- The callbacks are given an account as `{ id, email }`. When your user type has columns of its own, as with
  `createAuth<User>`, TypeScript asks for a cast where it is handed on: `auth.signIn(c, user as User, via, true)`,
  and the same in `finishTicket` and `confirm`.

## Registering one

The person is signed in, and their browser makes the key.

1. `POST /auth/passkeys/options` answers the options to give `navigator.credentials.create()`.
2. `POST /auth/passkeys` with `{ "response": <what the browser made>, "password": "…", "name": "Laptop" }` stores it
   and answers `201 { id, name }`. The password is asked for again, under the login's limit, because a passkey lets
   someone sign in later. An account with no password, such as one made through a provider, instead needs a session
   that is under 10 minutes old; otherwise the answer is `403 sign_in_again`. A response that does not check out,
   or a passkey that is already stored, answers `400 passkey_failed`.
3. `GET /auth/passkeys` lists a user's passkeys, each as `{ credential_id, name, created_at, last_used_at }`, and `DELETE /auth/passkeys/<id>`, where the id is the `credential_id`, with `{ "password": "…" }` (or a session under 10 minutes old for accounts without a password) removes one and revokes the account's other sessions (and pending login tickets when `revokeTickets` is passed).

A challenge works once and expires after 5 minutes.

## Signing in with one

No email is asked, so the options say nothing about who has an account.

1. `POST /auth/passkey/options` answers the options for `navigator.credentials.get()`.
2. `POST /auth/passkey/login` with `{ "response": <what the browser made> }` answers `{ token, user }`.

A failure is `401 passkey_failed`. A counter that does not go up means the passkey was copied, and is refused, unless
the device has no counter. These two routes and the two of the second step below share one limit of 30 requests per
address per 10 minutes, and a sign-in is two requests. Without `addressOf` everyone shares that count.

## As the second step

For a user who has two-factor on and the password, a passkey can answer the code step instead of an app code:

1. After `POST /auth/login` answers `{ twoFactor: true, ticket }`, call `POST /auth/passkey/second/options` with
   `{ "ticket": "…" }`. The options list only that user's passkeys.
2. `POST /auth/passkey/second` with `{ "ticket": "…", "response": … }` answers `{ token, user }`.

## Resetting a password removes passkeys

Finishing a [password reset](invites-and-links.md#password-reset) deletes the user's passkeys. A passkey added by
someone who held a session should not outlive the reset.
