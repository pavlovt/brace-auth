# Roadmap

0.1.0 is brace-cms's admin sign-in as a library. What a second user, kvesto, needs comes next; each item is
additive.

- **Kvesto adopts it.** The next step after 0.1.0, and what the items below are for. kvesto has its own `users`,
  OpenID Connect login with session cookies, and workspaces with invitations (`packages/server`). The move, in order:
  1. The three items it needs first: **table names** and **`onAccountCreated`** (cookie sessions with a cross-site check came in 0.3.0).
  2. In kvesto, mount `createAuth` and `createOAuth` beside its own `authorize`, keeping its existing users through a
     migration instead of a reset.
  3. Its workspace invitations on `createInvites`, with the workspace and role in the invite's JSON `data`.
  4. Its own login code and tests removed once the library covers them, with kvesto's tests unchanged, as it was for
     brace-cms.

  Done when kvesto signs in only through brace-auth and its dashboard works on a migrated database.
- **A table-names option.** kvesto already has a `users` table of its own.
- **An `onAccountCreated` hook**, for what an app does after an account exists, such as a workspace membership.
- **Email texts the app can override**; today they are fixed English.
- **`brace-auth/svelte`**: login, accept-invite, reset and two-factor components, with the app's own strings and CSS
  variables.
- **Visitor accounts** as a second router on the same realm model; they are in brace-cms today. Sign-up and
  verification for the user realm came in 0.4.0.
- **Tickets and passkey challenges in the database**, so the two steps of a login can reach different processes. The
  limits can be shared since 0.4.0.
- **Postgres and MySQL.** The library is synchronous and its SQL is SQLite's, so this means an async storage
  interface and a dialect layer: a release of its own.
- **Tests on better-sqlite3 and Node 20**, which `Db` allows but CI does not run yet.
