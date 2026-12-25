# Security

What the library stores, what it limits, and what it leaves to you. If you find a hole, please report it through the
[repository](https://github.com/pavlovt/brace-auth) rather than in public.

## What is stored

| Thing | Stored as |
| --- | --- |
| Passwords | scrypt with a random 16-byte salt, as `scrypt$salt$hash` |
| Session tokens | the SHA-256 hash only |
| Invite, reset and magic-link tokens | the SHA-256 hash only, used once, with an expiry |
| Backup codes | hashes only, each used once |
| The authenticator secret | in `users.totp_secret`: encrypted with AES-256-GCM when you give an `encryptionKey`, else as base64 |
| API keys | the SHA-256 hash only, and the first characters as a hint |
| Passkeys | the public key and a counter |

A copy of the database therefore holds no password, session token, link or API key that can be used as it is. Two
things in it are weaker.

The short codes: a sign-in code by email is six digits and a backup code is ten, and the hash of so few digits can
be found by trying them all. Someone with a copy could work out a sign-in code within the 15 minutes it lasts, and a
backup code, which is of use only together with the password.

The authenticator secret: it has to be read back to check a code, so it cannot be hashed. Give `createAuth` an
`encryptionKey` and it is stored encrypted:

```ts
createAuth(db, { /* … */ encryptionKey: process.env.AUTH_KEY });
```

The key is a secret of your app, 32 characters or more, kept outside the database. With it, a copy of the database
alone cannot make the codes of an authenticator app. Secrets that were stored before are encrypted when `createAuth`
runs. Keep the key: once secrets are encrypted, an app that is given another key or none does not work, because
every code would be refused: `auth.ready` is refused with the reason, and so is every request to `auth.routes`. The
functions of `auth` and the routers of passkeys and providers do not check it, so `await auth.ready` at the start,
which stops the app there.

Without a key, someone with the database can make codes for the accounts that have two-factor on. They would still
need the password.

## What is limited

| What | Limit |
| --- | --- |
| Wrong password or code for one email | 5, then locked until 15 minutes after the first of them (`429`) |
| Wrong password or code from one address | 30, then locked until 15 minutes after the first of them (`429`) |
| Asking for a reset link, a magic link or a sign-in code | 5 per email and 20 per address per hour, for each kind |
| Passkey sign-in and a passkey as the second step | 30 requests per address per 10 minutes, counted together; one sign-in is two requests |
| A code-step ticket | 5 minutes, once |
| A provider flow | 10 minutes, once, tied to one browser |
| A passkey challenge | 5 minutes, once |
| A session | 30 days, or the `days` of [`sessions`](sessions.md#how-long-a-session-lasts) |
| Signing up | 5 per email and 20 per address per hour |
| A sign-in code by email | 15 minutes, once; 5 wrong codes lock the email like wrong passwords |
| Asking to change the email | 5 per account per hour |

By default the limits are kept in memory, so a restart clears them, and several server processes each have their
own. `databaseLimits` keeps them in the `auth_limits` table instead, so they outlast a restart and every process
that opens the same database shares them:

```ts
import { databaseLimits } from 'brace-auth';

const limits = databaseLimits(db);
const auth = createAuth(db, { /* … */ limits });
const passkeys = createPasskeys(db, { /* … */ limits });
```

Use it whenever you run more than one process. It costs one small write per counted request. `limits` takes any
function `(name, { max, windowMs }) => { hit, blocked, undo, clear }`, so a store of your own fits too, such as one
in Redis; each of the four may answer at once or with a promise.

A wrong password or code is counted before it is checked, and the count is taken back when it was right. So tries
made at the same moment cannot all be checked before the lock has seen any of them: of twelve at once, five are
checked and seven are refused.

The tickets of the two-factor code step and the challenges of passkeys are kept in the database, in `auth_tickets`,
so the two steps of such a login may reach different processes.

## What the answers do not give away

- A wrong email and a wrong password both answer `401 invalid_credentials`, and the unknown email still pays for a
  password check, so the two take the same time.
- Asking for a reset or a magic link answers `202` whether or not the email has an account, and under the same limits.
- Signing in with a passkey asks for no email, so the options do not say who has one.

Creating accounts is not open unless you turn on [`signUp`](accounts.md#signing-up), and every account is made through [`newAccount`](hooks.md#newaccounthow), where your hook says no to what you do not want. A sign-up with verification answers the same whether or not the email has an account; without verification it answers `409 email_taken`, which tells anyone who asks. Accepting an invite for an email that already has an account answers `409 email_taken` too, but invites are made by your own admins, who can know that anyway.

## How the second step holds

- A correct password does not clear the failures before the code is given, so knowing the password does not buy more
  guesses at the code.
- A code is used once. The step it was made for cannot be used again, so a code that was watched over a shoulder is of
  no use.
- A magic link, a provider and an invite that resets a password stand in for the password only: the code is still
  asked, unless a passkey that checked the person was used.
- A reset by an emailed link ends all the user's sessions and removes their passkeys and API keys. A reset through
  an [invite](invites-and-links.md#invites-that-reset-a-password) ends the sessions and keeps the rest.
- Enabling or disabling two-factor, removing a passkey or unlinking a provider asks for the password (or a session under 10 minutes old for accounts without one) and ends the account's other sessions and pending login tickets.

## Providers

The ID token is checked by `oauth4webapi`, with PKCE and a nonce. The flow is also tied to the browser that began it,
so an address someone else began cannot sign you in as them. An account is matched to a sign-in by the provider's own
id first, and by email only when the provider vouches for it; see
[Matching and making accounts](providers.md#matching-and-making-accounts). Never set `trustEmail` for a Microsoft
tenant you do not control.

## What is not here

- **Password checks beyond length, unless you ask.** Passwords must be 8 to 200 characters. A check against known
  breaches is one line: [`checkPassword: breachedPassword()`](accounts.md#checking-passwords).
- **A captcha.** Public forms are protected by limits, by email verification and by a honeypot field; see
  [Keeping bots out](accounts.md#keeping-bots-out) for adding a challenge of your own.
- **Email.** The library writes the text of a link; your `send` sends it and you keep it from being intercepted.
- **Roles.** The library says who someone is. What they may do is yours; see [Recipes](recipes.md#add-roles-through-newaccount).

## On the client

The token is all that is needed to act as the user, so where it lives matters.

- If a server of yours calls the API, as brace-cms's admin does, keep the token on that server and give the browser
  your own session cookie. The token then never reaches page scripts.
- If a page calls the API directly, use [cookie sessions](sessions.md#cookie-sessions): the token is in an `HttpOnly`
  cookie that no script can read, and requests that other sites start are refused. Ask `auth.session.refuses` in
  front of your own routes as well.
- A token kept in `localStorage` instead can be read by any script on the page, so a cross-site script in the page is
  enough to take it.
- Always use `https`. Passkeys and secure cookies need it anyway.
- Show the backup codes once and tell the person to save them. They are not shown again.
- On logout call `POST /auth/logout` as well as forgetting the token, so the session is gone on the server.
