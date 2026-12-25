# Roadmap

0.6.0 is brace-cms's admin sign-in as a library, with what a public app needs beside it: sign-up, the account
page, API keys, a client, and Postgres and MySQL. What a second user, kvesto, needs comes next; each item is
additive.

- **Kvesto adopts it.** The next step, and what the first items below are for. kvesto has its own `users`,
  OpenID Connect login with session cookies, and workspaces with invitations (`packages/server`). The move, in order:
  1. The two items it needs first: **table names** and **`onAccountCreated`** (cookie sessions with a cross-site check came in 0.3.0).
  2. In kvesto, mount `createAuth` and `createOAuth` beside its own `authorize`, keeping its existing users through a
     migration instead of a reset.
  3. Its workspace invitations on `createInvites`, with the workspace and role in the invite's JSON `data`.
  4. Its own login code and tests removed once the library covers them, with kvesto's tests unchanged, as it was for
     brace-cms.

  Done when kvesto signs in only through brace-auth and its dashboard works on a migrated database.
- **A table-names option.** kvesto already has a `users` table of its own.
- **An `onAccountCreated` hook**, for what an app does after an account exists, such as a workspace membership.
- **`brace-auth/svelte`**: login, accept-invite, reset and two-factor components, with the app's own strings and CSS
  variables.
- **Visitor accounts** as a second router on the same realm model; they are in brace-cms today. Sign-up and
  verification for the user realm came in 0.4.0.
- **A call inside the app's own Postgres or MySQL transaction.** Since 0.5.0 the library runs on the three
  databases, with transactions of its own; `auth.removeAccount` and the like cannot yet join one the app began with
  Drizzle.
- **MariaDB and Node 20 in CI.** Both should work (the SQL avoids what MariaDB lacks, and nothing needs
  `node:sqlite`), but neither is run.
