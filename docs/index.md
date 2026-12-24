# brace-auth

![brace-auth: a padlock inside braces](images/banner.png)

Sign-in for [Hono](https://hono.dev) apps on SQLite: passwords, two-factor login, invites, password reset, magic
links, passkeys and sign-in with providers. Your app keeps its roles, permissions and mail; the library keeps the
accounts, sessions and the checks.

brace-auth is the sign-in code of [brace-cms](https://pavlovt.github.io/brace-cms/), moved into a library so another
admin can use it. It is MIT licensed, ESM only, and written in TypeScript.

## What 0.1.0 includes

- **Passwords** hashed with scrypt, a lock after five failures, and limits per address.
- **Two-factor login** with an authenticator app (TOTP), a QR code and ten backup codes.
- **Invites, password reset and magic links** as hashed, single-use tokens.
- **Passkeys** as a second factor or on their own.
- **Providers**: Google, Microsoft, GitHub, Apple and any OpenID Connect provider, with linked identities.
- **Sessions** as bearer tokens, or in an `HttpOnly` cookie with a check against requests other sites start.
- **Any SQLite**: `node:sqlite` or better-sqlite3, through a small interface.

## What stays in your app

Roles and permissions, workspaces, profile fields, where the audit log is stored, and how mail is sent. You pass a
hook for each: [`newAccount`, `onEvent`, `links.send`](guide/hooks.md).

## Guides

1. [Getting started](guide/getting-started.md): install, a first server, and the first requests.
2. [Database](guide/database.md): the connection the library needs, the tables, and realms.
3. [Sessions](guide/sessions.md): bearer tokens, logging out, and protecting your own routes.
4. [Two-factor](guide/two-factor.md): authenticator codes, backup codes, and requiring them.
5. [Invites and links](guide/invites-and-links.md): invites, password reset and magic links.
6. [Passkeys](guide/passkeys.md): registering and signing in with them.
7. [Providers](guide/providers.md): sign-in with Google and the others.
8. [Hooks](guide/hooks.md): every option the app passes, and when it is called.
9. [Recipes](guide/recipes.md): roles, email, auditing, better-sqlite3 and more.
10. [API](guide/api.md): every export and every route.
11. [Security](guide/security.md): what is stored, what is limited, and what to do on the client.

## More

- [DESIGN.md](https://github.com/pavlovt/brace-auth/blob/main/DESIGN.md): why it is built the way it is.
- [ROADMAP.md](https://github.com/pavlovt/brace-auth/blob/main/ROADMAP.md): what comes next.
- [Source on GitHub](https://github.com/pavlovt/brace-auth).
