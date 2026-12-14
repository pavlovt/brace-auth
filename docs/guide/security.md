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
| The authenticator secret | in `users.totp_secret`, as base64 |
| Passkeys | the public key and a counter |

A copy of the database therefore cannot be used to sign in as anyone: not as a session, not as a link, and not by
reading passwords. The authenticator secret is the exception. It has to be read back to check a code, so it is not
hashed, and someone with the database can make codes for the accounts that have it on. They would still need the
password. If that matters to you, keep the database file and its backups as private as you would a key.

## What is limited

| What | Limit |
| --- | --- |
| Wrong password or code for one email | 5, then locked for 15 minutes (`429`) |
| Wrong password or code from one address | 30, then locked for 15 minutes (`429`) |
| Asking for a reset or magic link | 5 per email and 20 per address per hour |
| Passkey sign-in | 30 tries per address per 10 minutes |
| A code-step ticket | 5 minutes, once |
| A provider flow | 10 minutes, once, tied to one browser |
| A passkey challenge | 5 minutes, once |
| A session | 30 days |

The limits are kept in memory, so a restart clears them, and several server processes each have their own. Per-email
locking is what stops guessing one account's password, and it holds in one process. If you run several, put a limit
on the login in front of them.

## What the answers do not give away

- A wrong email and a wrong password both answer `401 invalid_credentials`, and the unknown email still pays for a
  password check, so the two take the same time.
- Asking for a reset or a magic link answers `202` whether or not the email has an account, and under the same limits.
- Signing in with a passkey asks for no email, so the options do not say who has one.

Creating accounts is not open: only [`newAccount`](hooks.md#newaccounthow) makes one, and your hook says no to what you do not want. Accepting an invite for an email that already has an account does answer `409 email_taken`, but invites are made by your own admins, who can know that anyway.

## How the second step holds

- A correct password does not clear the failures before the code is given, so knowing the password does not buy more
  guesses at the code.
- A code is used once. The step it was made for cannot be used again, so a code that was watched over a shoulder is of
  no use.
- A magic link, a provider and an invite that resets a password stand in for the password only: the code is still
  asked, unless a passkey that checked the person was used.
- A reset ends all the user's sessions and removes their passkeys.
- Enabling or disabling two-factor, removing a passkey or unlinking a provider asks for the password (or a session under 10 minutes old for accounts without one) and ends the account's other sessions and pending login tickets.

## Providers

The ID token is checked by `oauth4webapi`, with PKCE and a nonce. The flow is also tied to the browser that began it,
so an address someone else began cannot sign you in as them. An account is matched to a sign-in by the provider's own
id first, and by email only when the provider vouches for it; see
[Matching and making accounts](providers.md#matching-and-making-accounts). Never set `trustEmail` for a Microsoft
tenant you do not control.

## What is not here

- **Cookie sessions and CSRF.** Sessions are bearer tokens, sent in a header. See [Sessions](sessions.md#why-bearer-tokens-only).
- **Password checks beyond length.** Passwords must be 8 to 200 characters. There is no list of common passwords and no
  check against breaches. Add one in front of the routes if you need it.
- **Email.** The library writes the text of a link; your `send` sends it and you keep it from being intercepted.
- **Roles.** The library says who someone is. What they may do is yours; see [Recipes](recipes.md#add-roles-through-newaccount).
- **A shared limiter.** See above.

## On the client

The token is all that is needed to act as the user, so where it lives matters.

- If a server of yours calls the API, as brace-cms's admin does, keep the token on that server and give the browser
  your own session cookie. The token then never reaches page scripts.
- If a page calls the API directly, a token in `localStorage` can be read by any script on the page. A cross-site
  script in the page is then enough to take it. Keep the page free of third-party scripts, send a strict
  `Content-Security-Policy`, and prefer `sessionStorage` or memory over `localStorage` for a short-lived login.
- Always use `https`. Passkeys and secure cookies need it anyway.
- Show the backup codes once and tell the person to save them. They are not shown again.
- On logout call `POST /auth/logout` as well as forgetting the token, so the session is gone on the server.
