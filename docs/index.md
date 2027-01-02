# brace-auth

![brace-auth: a padlock inside braces](images/banner.webp)

Sign-in for [Hono](https://hono.dev) apps on SQLite, Postgres or MySQL: passwords, sign-up, two-factor login, invites, password reset,
magic links, passkeys, sign-in with providers and API keys. Your app keeps its roles, permissions and mail; the library keeps the
accounts, sessions and the checks.

brace-auth is the sign-in code of [brace-cms](https://pavlovt.github.io/brace-cms/), moved into a library so another
admin can use it. It is MIT licensed, ESM only, and written in TypeScript.

## What it includes

- **Passwords** hashed with scrypt, a lock after five failures, and limits per address.
- **Two-factor login** with an authenticator app (TOTP), a QR code and ten backup codes.
- **Sign-up** with email verification, limits and a honeypot, and a check of passwords against known breaches.
- **Invites, password reset, magic links and sign-in codes** as hashed, single-use tokens.
- **The account page**: change the password or the email, see and end sessions, delete the account.
- **API keys**, hashed, with the app's own data.
- **For admins**: ban an account, end its sessions, sign in as a user.
- **A typed client** and an OpenAPI fragment of the routes.
- **Passkeys** as a second factor or on their own.
- **Providers**: Google, Microsoft, GitHub, Apple and any OpenID Connect provider, with linked identities.
- **Sessions** as bearer tokens, or in an `HttpOnly` cookie with a check against requests other sites start, with
  limits that can be shared between processes.
- **SQLite, Postgres or MySQL**: a `node:sqlite` or better-sqlite3 connection as it is, or any Drizzle database.

## What stays in your app

Roles and permissions, workspaces, profile fields, where the audit log is stored, and how mail is sent. You pass a
hook for each: [`newAccount`, `onEvent`, `links.send`](guide/hooks.md).

## Guides

1. [Getting started](guide/getting-started.md): install, a first server, and the first requests.
2. [Database](guide/database.md): SQLite, Postgres or MySQL, Drizzle, the tables, and realms.
3. [Sessions](guide/sessions.md): bearer tokens, logging out, and protecting your own routes.
4. [Accounts](guide/accounts.md): signing up, and changing the password, the email and deleting the account.
5. [Two-factor](guide/two-factor.md): authenticator codes, backup codes, and requiring them.
6. [Invites and links](guide/invites-and-links.md): invites, password reset, magic links and sign-in codes.
7. [Passkeys](guide/passkeys.md): registering and signing in with them.
8. [Providers](guide/providers.md): sign-in with Google and the others.
9. [API keys](guide/api-keys.md): keys for programs that call your app.
10. [Admin](guide/admin.md): banning, ending sessions and signing in as a user.
11. [Client and OpenAPI](guide/client.md): typed calls to the routes, and their description.
12. [Hooks](guide/hooks.md): every option the app passes, and when it is called.
13. [Recipes](guide/recipes.md): roles, email, auditing, better-sqlite3 and more.
14. [API](guide/api.md): every export and every route.
15. [Security](guide/security.md): what is stored, what is limited, and what to do on the client.
16. [brace-auth and better-auth](guide/comparison.md): where the two differ, and which fits which project.

## More

- [DESIGN.md](https://github.com/pavlovt/brace-auth/blob/main/DESIGN.md): why it is built the way it is.
- [ROADMAP.md](https://github.com/pavlovt/brace-auth/blob/main/ROADMAP.md): what comes next.
- [Source on GitHub](https://github.com/pavlovt/brace-auth).
