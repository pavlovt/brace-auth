# Accounts

What people do with their own account: make one, change its password or its email, and delete it. Each part is off
until you turn it on, except changing the password.

## Signing up

By default nobody can make an account by themselves: there is the first-run setup, and after it invites and
providers. `signUp` opens a form to everyone:

```ts
createAuth(db, {
  // …
  signUp: true,
  newAccount: (how) => {
    if (how.via === 'signup') return { role: 'member' };
    // …
  },
  links: { tokens: createTokens(db), magic: false, url, send },
});
```

`newAccount` is asked with `{ via: 'signup' }`, so the app says what such an account gets, or returns `null` to
refuse. `GET /auth/status` then has `signUp: true`, for the login page.

The first account is still the owner's, made at `POST /auth/setup`. Until it exists, signing up answers
`409 setup_required`, so a visitor cannot get there first and leave the app without an admin.

### With verification

With [`links`](invites-and-links.md#password-reset-and-magic-links), the email address is checked first:

1. `POST /auth/signup` with `{ "email": "…", "password": "…" }` answers `202 { "ok": true }` and sends a link. Your
   `links.url` is asked for the kind `'verify'`.
2. The link works once, for 24 hours.
3. `POST /auth/signup/confirm` with `{ "token": "…", "password": "…" }` makes the account and answers
   `201 { token, user }`, signed in. Your page at the link asks for the password again.

Nothing is made before the link is opened. The password's hash waits with the token, so an address that was never
confirmed never becomes an account, and nobody can hold an address that is not theirs.

The password is asked again because the link alone must not be enough. Anyone can type your address into the form
with a password of their own; if opening the email made the account, you would be signed in to an account that
someone else can sign in to as well. With the password asked, their link makes nothing for you. A wrong password
answers `401 invalid_credentials` and counts toward the login's lock. Each request has its own link, so a later one
for the same address does not replace an earlier one.

The first answer is the same when the address already has an account, and then no email is sent, so the form does not
tell anyone who has one. The link answers `409 email_taken` when the address was taken in between, and `403 refused`
when `newAccount` returns `null`.

### Without verification

Without `links`, or with `signUp: { verify: false }`, `POST /auth/signup` makes the account at once and answers
`201 { token, user }`. It then has to answer `409 email_taken` for an address that has an account, which tells a
visitor that it does. Use it when that is acceptable, such as on an internal tool.

### Keeping bots out

The library does not have a captcha. What it does:

- **Limits.** Signing up is limited to 5 per email and 20 per address per hour, then `429 too_many_attempts`. Pass
  [`addressOf`](hooks.md#addressofc) so the address limit has something to count, and
  [`databaseLimits`](security.md#what-is-limited) when you run more than one process.
- **Verification.** A bot that cannot read the mailbox gets nothing.
- **A honeypot.** Put a field in the form that people never see, named `website`, and send it with the body. A form
  that fills it is taken for a bot's: with verification it is answered `202` like everyone and nothing happens, and
  without it `403 refused`. `signUp: { honeypot: 'nickname' }` changes the field's name.

```html
<input name="website" tabindex="-1" autocomplete="off" style="position:absolute; left:-9999px" aria-hidden="true">
```

If you want a challenge as well, such as Cloudflare Turnstile, put your own middleware in front of the route:

```ts
app.use('/auth/signup', async (c, next) => {
  if (!(await passedChallenge(c))) return c.json({ error: 'refused' }, 403);
  await next();
});
app.route('/auth', auth.routes);
```

## Changing the password

`POST /auth/password` with `{ "password": "<the current one>", "newPassword": "…" }` and a session answers `204`. The
other sessions of the account end, and any reset or sign-in link that was on its way stops working.

An account that has no password, made through a provider, leaves `password` out and gets its first one. Its session
must then be under 10 minutes old, or the answer is `403 sign_in_again`.

A wrong current password counts toward the login's lock, like a failed login.

## Checking passwords

Passwords must be 8 to 200 characters. `checkPassword` adds your own rule, wherever a password is set: setup,
sign-up, an invite, a reset and a change. It returns what is wrong, or `null`:

```ts
import { breachedPassword } from 'brace-auth';

createAuth(db, {
  // …
  checkPassword: breachedPassword(),
});
```

`breachedPassword()` refuses a password that has appeared in a known breach, by asking
[Have I Been Pwned](https://haveibeenpwned.com/Passwords). Only the first five characters of the password's SHA-1
leave your server, so the service cannot learn the password. If the service does not answer within two seconds the
password is allowed: a sign-up must not depend on someone else's server. It takes `{ timeoutMs, message, fetch }`.

A refused password is answered like one that fails the schema, so a form shows it the same way:

```json
{ "error": "invalid", "issues": { "password": ["This password has appeared in a data breach. Choose another."] } }
```

Your own check gets the email too, `(password, { email })`, and may be async.

## Changing the email

Off unless you turn it on with `changeEmail: true`. It needs `links`, because the new address has to be checked, and
your `links.url` has to know the kind `'email'`.

1. `POST /auth/email` with `{ "email": "<the new one>", "password": "…" }` and a session answers `202 { "ok": true }`
   and sends a link to the new address. Your `links.url` is asked for the kind `'email'`. An account without a
   password leaves it out and needs a session under 10 minutes old, as when
   [changing the password](#changing-the-password).
2. `POST /auth/email/confirm` with `{ "token": "…" }` changes the address and answers `{ ok, user }`. It needs no
   session, so the link can be opened in another browser.

Until then the account keeps its old address. Afterwards the old address is told that it was changed, and a reset or
sign-in link that had been sent to it stops working. The first answer is the same when the new address is someone
else's, and then no email is sent; the link answers `409 email_taken` if it was taken in between. Asking is limited
to 5 an hour per account.

## Deleting the account

Off unless you say who may. `mayDeleteAccount` is asked for the user and answers yes or no:

```ts
createAuth(db, {
  // …
  mayDeleteAccount: async (user) => user.role !== 'admin' || (await countAdmins()) > 1,
});
```

`POST /auth/account/delete` with `{ "password": "…" }` and a session then answers `204`, or `403 refused` when your
hook says no. An account without a password leaves it out and needs a session under 10 minutes old. The account
goes with its sessions, passkeys, linked providers, API keys and pending links. Rows of your own that point at the
user are yours to remove, best with `ON DELETE CASCADE`: a foreign key without it refuses the delete.
[`onEvent`](hooks.md#oneventc-event) is told `user.delete` after the account is gone, which suits what is kept
outside the database. `auth.removeAccount`, called by your own code, writes no event.
