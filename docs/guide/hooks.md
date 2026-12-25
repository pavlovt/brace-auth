# Hooks

The library decides how someone proves who they are. Everything about your app is a function you pass in. This page
lists each one, when it is called and what it must return.

They are options of [`createAuth`](api.md#createauth) unless the heading says otherwise.

## `newAccount(how)`

Called when an account is about to be made, and it returns the columns of the new row, or `null` to refuse. It is
required.

```ts
newAccount: (how) => {
  if (how.via === 'setup') return { role: 'admin' };                    // the first account
  if (how.via === 'invite') return { role: how.data.role === 'admin' ? 'admin' : 'editor' };
  return null;                                                          // via a provider: nobody new
},
```

`how` is one of:

| `how` | When |
| --- | --- |
| `{ via: 'setup' }` | `POST /auth/setup`, the first account on an empty database |
| `{ via: 'invite', data }` | An invite is accepted. `data` is what you gave to `invites.issue`. |
| `{ via: 'provider', provider }` | Someone signs in through a [provider](providers.md) and has no account yet |
| `{ via: 'signup' }` | Someone [signs up](accounts.md#signing-up), when `signUp` is on |

The returned columns go into the `INSERT` beside the id, email and password. They must be columns of `users` that you
added with `ALTER TABLE`; see [your own columns](database.md#your-own-columns). The library does not rely on a column
default: with `role TEXT NOT NULL DEFAULT 'admin'`, a path you forgot would silently make admins, but here the hook
runs for every path and you say what each gets.

Returning `null` answers `403 refused` on setup, invite and sign-up, and `403 no_account` for a provider.

## `me(user)`

What `GET /auth/me` adds to the answer beside the `user`, such as what the user may do:

```ts
me: (user) => ({ permissions: permissionsOf(user.role) }),
```

It is required; pass `() => ({})` for nothing.

## `columns`

The names of the columns of `users` that your app owns, such as `['role']`. They are read with the id and email into
every user the library gives you, and sent in `user` of the login. Nothing else of the row is: not the password hash,
and not the secrets.

## `addressOf(c)`

Gives the client's address for the limits, or `null`. A `Context` is Hono's; read your proxy's header there:

```ts
addressOf: (c) => c.req.header('x-forwarded-for')?.split(',')[0]?.trim() ?? null,
```

Only trust a header that your own proxy sets. One that a client can send lets them pick their own address and so skip
the limit. Without this hook, the limits per address on login, emailed links and sign-up are skipped, and only the
limits per email apply (passkey sign-in limits still share one bucket).

## `onEvent(c, event)`

Called for what you may want in an audit log, and also by `createPasskeys` and `createOAuth`. An `event` is:

```ts
type AuthEvent = {
  action: string;                          // 'auth.login', 'user.join', …
  actor?: string;                          // the email, usually
  realm?: string;                          // 'users'
  subjectId?: string;                      // the account the event is about
  details?: Record<string, unknown> | null;
  always?: boolean;                        // keep it even when the request would not be logged otherwise
};
```

`always` is set on what a log of logins is for: a try at a login, a failed code, a requested link, a sign-up that
was asked for or refused. Your hook decides what that does, so a request that is not normally logged can still be.

The actions:

| `action` | When |
| --- | --- |
| `auth.setup` | The first account was made |
| `auth.login_failed` | Every try at a password, and at a code of the second step, told before it is checked: a right one is followed by `auth.login` or `auth.login_password`, so a try that failed is one with nothing after it. Also a wrong emailed code, an unknown passkey and a refused provider. |
| `auth.login_password` | The password was right, or a magic link, a sign-in code or a provider stood in for it, and the code is still to come |
| `auth.login` | A session was started |
| `auth.logout` | A session was ended |
| `user.join` | An account was made by an invite or a provider |
| `user.signup`, `auth.signup_requested`, `auth.signup_refused` | An account was made by signing up; a sign-up was asked for; a honeypot was filled |
| `user.delete` | Someone deleted their own account |
| `user.password_reset` | An invite for an existing account set a password |
| `auth.password_reset` | A reset link set a password |
| `auth.link_requested` | A reset link, a magic link or a sign-in code was asked for, with the `kind` in `details` |
| `auth.password_change` | The password was changed while signed in |
| `auth.email_change_requested`, `auth.email_change` | A new email address was asked for; it was confirmed, with the old one as `was` in `details` |
| `auth.session_revoked`, `auth.sessions_revoked` | Someone ended one of their sessions, or all the others |
| `auth.api_key_added`, `auth.api_key_removed` | API keys made and removed through the routes |
| `auth.impersonate` | An admin started a session as the subject |
| `auth.two_factor_setup`, `auth.two_factor_enable`, `auth.two_factor_disable`, `auth.backup_codes`, `auth.two_factor_failed` | Changes to two-factor |
| `auth.passkey_added`, `auth.passkey_removed` | Passkeys. For another realm the prefix is the realm's `event.prefix`. |
| `auth.identity_linked`, `auth.identity_unlinked` | Providers linked to an account |

The hook must not throw. Do not put secrets in what it writes; the library never gives it a password or token.

## `links.send(to, subject, text)`

Your mail transport; see [Invites and links](invites-and-links.md#password-reset-and-magic-links). It is called after
the answer is decided and must not tell the caller whether it worked: the request always answers `202`.

It may return a promise. The library does not wait for it, so how long your mail server takes tells nobody whether
an address has an account, and a failure never fails the request: it goes to `links.onError(error, mail)`, or to
`console.error` when you gave none.

```ts
send: (to, subject, text) => mailer.send({ to, subject, text }),
onError: (error, mail) => log.error({ error, to: mail.to, kind: mail.kind }, 'an email could not be sent'),
```

## `links.compose(mail)`

The emails are worded in English by the library. `compose` puts your own words, or the reader's language, in their
place: it gets what the email is for and returns `{ subject, text }`, or `null` to keep the library's wording for
that one.

```ts
compose: (mail) => {
  if (mail.kind === 'reset') return { subject: 'Neues Passwort', text: `Hier setzt du dein Passwort neu:\n\n${mail.url}\n` };
  if (mail.kind === 'code') return { subject: 'Dein Code', text: `Dein Code ist ${mail.code}.\n` };
  return null;
},
```

| `mail.kind` | Sent when | Carries |
| --- | --- | --- |
| `reset` | a password reset is asked for | `url` |
| `magic` | a sign-in link is asked for | `url` |
| `code` | a sign-in code is asked for | `code` |
| `verify` | someone signs up | `url` |
| `email` | a new email address is asked for, to the new address | `url` |
| `email_changed` | the address was changed, to the old address | `email`, the new one |

Every `mail` has `to`. `defaultMail(mail)` gives the library's own wording, to wrap or to fall back on.

## `links.url(kind, token)`

The address in the email. `kind` is `'reset'`, `'magic'`, `'verify'` for a [sign-up](accounts.md#with-verification) or
`'email'` for a [new email address](accounts.md#changing-the-email). Put the token in a page of yours, not on the API,
so the page can call the confirm route of that kind.

## `twoFactorRequired()`

Whether two-factor is required of everyone; see [Requiring it](two-factor.md#requiring-it).

## `external(request)`

For an app where something outside knows who is calling, such as a login proxy in front of it. `GET /auth/me` asks it
first. It answers:

- `{ user }`: this is who it is. `me` answers `{ user, …, outside: true }` with no two-factor.
- `{ refused, status }`: send the error with that status, 403 or 500.
- `null`: nothing outside knew, so the session token is used as usual.

`GET /auth/status` then says `outside: true`, with `passwordLogin`, for the login page.

## `passwordLogin`

On by default. With `false`, `POST /auth/setup`, `/login`, `/login/code` and `/invite/<token>` answer
`404 password_login_off`. Reset links, magic links, sign-in codes, sign-up and `POST /auth/password` are not there at
all, so they answer a plain `404`. Changing the email still works. Use it with `external` or only providers.

## `status`

Extra keys for `GET /auth/status`, such as a theme for the login page. They are added last, so they can also replace
one of the library's own.

## `providers` and `passkeys`

Only for what `GET /auth/status` tells the login page: `providers` is the list of `{ name, label }` to show as
buttons, and `passkeys: true` shows the passkey button. They do not turn anything on; see [Providers](providers.md)
and [Passkeys](passkeys.md).

## `session`

How a session's token travels. Without it the token is in the answer and comes back as a bearer token.
`cookieSession()` keeps it in an `HttpOnly` cookie, for a browser app that calls the API itself; see
[Sessions](sessions.md#cookie-sessions).

## `sessions`

`{ days, renew }`: how long a session lasts and whether using it starts that time again; see
[Sessions](sessions.md#how-long-a-session-lasts).

## `limits`

Where the limits are kept. The default is the memory of the process; `databaseLimits(db)` shares them between
processes; see [Security](security.md#what-is-limited).

## `encryptionKey`

A secret of your app, 32 characters or more. With it the authenticator secrets are stored encrypted; see
[Security](security.md#what-is-stored).

## `checkPassword(password, { email })`

Says what is wrong with a new password, or `null`; see [Checking passwords](accounts.md#checking-passwords).

## `signUp`

`true`, or `{ verify, honeypot }`, lets anyone make an account; see [Signing up](accounts.md#signing-up).

## `changeEmail`

`true` lets users [change their email address](accounts.md#changing-the-email). It needs `links`.

## `mayDeleteAccount(user)`

Whether this user may delete their own account. Without it nobody may; see
[Deleting the account](accounts.md#deleting-the-account).

## `apiKeys`

`true` adds the routes for users to make their own [API keys](api-keys.md).

## `issuer`

The name an authenticator app shows beside the account. Required.
