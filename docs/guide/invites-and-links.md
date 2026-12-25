# Invites and links

Invites make accounts; reset links and magic links act on accounts that exist. All three are single-use tokens that
are stored only as hashes. This page covers each, and the options that send them.

## Invites

An invite is for an email address. Your app makes it, for instance from an admin screen, and sends the link. The
library has the routes that accept it.

```ts
import { createInvites } from 'brace-auth';

const invites = createInvites(db);                       // links last 7 days; createInvites(db, { days: 14 })
const { invite, token } = await invites.issue('ed@example.com', { role: 'editor' }, { createdBy: admin.email });
// send `https://app.example.com/invite?token=${token}` to ed@example.com
```

The token is returned this once. A new invite for the same email replaces the earlier one. Give the email trimmed
and in lower case: `issue` stores it as it is given, and the login looks for the lower case form. The second argument is
the invite's `data`: any JSON you want carried to the moment it is accepted, such as a role. The library does not
look inside it.

The person's page then calls:

- `GET /auth/invite/<token>` answers `{ email, reset: false, … }` with the invite's `data` spread in beside the email,
  so a page can say who is invited and as what. An unknown or expired token is `404 not_found`.
- `POST /auth/invite/<token>` with `{ "password": "…" }` makes the account and answers `201 { token, user }`, logged
  in. The invite is used up. An email that already has an account answers `409 email_taken`.

At that moment the library calls [`newAccount`](hooks.md#newaccounthow) with `{ via: 'invite', data }`, and the
columns it returns are the new account's. Returning `null` refuses the invite with `403 refused`.

The rest of managing invites is yours. Each of these returns a promise:

| Call | Does |
| --- | --- |
| `invites.list()` | The open invites, newest first. Expired ones are removed. |
| `invites.get(id)` | One invite by id. |
| `invites.revoke(id)` | Takes one back. Gives `false` when there is none. |
| `invites.find(token)` | The invite a token belongs to, unless it has expired. |
| `invites.use(id)` | Uses one up, as accepting it does, for a route of your own that accepts invites. |

## Invites that reset a password

Pass `userId` to make an invite for an account that exists:

```ts
await invites.issue(user.email, {}, { userId: user.id, createdBy: admin.email });
```

`GET /auth/invite/<token>` then answers `reset: true`, and `POST` sets that user's password and ends all their
sessions instead of making an account. If the user has [two-factor](two-factor.md) on, the answer is the code step,
not a session: setting a password does not skip it. A banned account answers `403 banned`.

Unlike the [emailed reset](#password-reset), this one keeps the user's passkeys and API keys. Remove them yourself
when the reset is because someone else had the account: `auth.apiKeys.revokeAll(user.id)`, and the passkeys from
their table.

This is the way for an admin to start a reset for someone. For people to ask for their own, use the links below.

## Password reset and magic links

These are the emailed links people ask for themselves. They exist when you pass `links`:

```ts
import { createTokens } from 'brace-auth';

createAuth(db, {
  // …
  links: {
    tokens: createTokens(db),
    magic: true,
    // kind is 'reset', 'magic', 'verify' (a sign-up) or 'email' (a new address): a page of yours for each
    url: (kind, token) => `https://app.example.com/link/${kind}?token=${token}`,
    send: (to, subject, text) => mailer.send({ to, subject, text }),
  },
});
```

- `tokens` is where the single-use tokens are kept.
- `magic` turns magic links on, and `codes` [sign-in codes](#sign-in-codes). Password reset is on whenever `links` is.
- `links` is also what [verifies a sign-up](accounts.md#with-verification) and a
  [new email address](accounts.md#changing-the-email).
- `url(kind, token)` is the address that goes in the email. Your page there reads the token and calls the confirm
  route below.
- `send(to, subject, text)` is your mail transport. The library writes the subject and the text, which holds the link
  on its own line.
- [`compose(mail)`](hooks.md#linkscomposemail) puts your own wording in place of the library's, and `onError(error,
  mail)` hears of an email that could not be sent.

Reset links, magic links and sign-in codes need `passwordLogin`, which is on unless you turn it off. The link that
confirms a new email address does not.

### Password reset

1. `POST /auth/password-reset` with `{ "email": "…" }`. The answer is `202 { "ok": true }` whether or not the email
   has an account, and the limits are the same, so the answer does not tell anyone who has one.
2. The person gets the link, which works once for 30 minutes.
3. `POST /auth/password-reset/confirm` with `{ "token": "…", "password": "…" }` sets the password, ends all the user's
   sessions and removes their passkeys and [API keys](api-keys.md), so nothing added by someone who held a session
   outlives the reset.
   It answers `{ "ok": true }`, or `404 not_found` for a token that is unknown, used or expired. Signing in is then the
   normal login.

### Magic links

1. `POST /auth/magic-link` with `{ "email": "…" }` answers `202` the same way. The link works once for 15 minutes.
2. `POST /auth/magic-link/confirm` with `{ "token": "…" }` answers `{ token, user }`, or the code step when the user has
   [two-factor](two-factor.md) on. A link stands in for the password, not for the second step.

Magic links answer `404` when `magic` is false.

### Sign-in codes

A link opens in whatever browser the mail app picks, which on a phone is often not the one that asked. A code can be
typed into the page that asked. `codes: true` in `links` turns them on:

1. `POST /auth/email-code` with `{ "email": "…" }` answers `202` the same way as a link, and sends six digits that
   work once, for 15 minutes.
2. `POST /auth/email-code/confirm` with `{ "email": "…", "code": "…" }` answers `{ token, user }`, or the code step of
   [two-factor](two-factor.md). A wrong code answers `401 invalid_code`.

Six digits can be guessed, so wrong codes count like wrong passwords: five for an email lock it until 15 minutes
after the first of them. Asking
for a new code replaces the old one, and a pending magic link of the same person.

### Limits

Asking for a link or a code is limited to 5 per email and 20 per address per hour, counted for each kind (reset
links, magic links, sign-in codes) on its own, and answers `429 too_many_attempts` with a `Retry-After` header after
that. Pass [`addressOf`](hooks.md#addressofc) so the address limit has something to count; without it, only the
limit per email applies.

## Tokens on their own

`createTokens(db)` is what `links.tokens` is, and you can use it for links of your own:

```ts
const tokens = createTokens(db);
const token = await tokens.issue('verify', 'user', user.id, user.email);   // replaces the user's older 'verify' token
await tokens.consume(token, 'verify');   // { kind, subject, subject_id, email, extra }, once; then undefined
await tokens.revoke('user', user.id);    // drops all of the user's tokens, or pass a kind as a third argument
```

Kinds are `reset`, `magic`, `verify` and `exchange`, which last 30 minutes, 15 minutes, 24 hours and 2 minutes.
