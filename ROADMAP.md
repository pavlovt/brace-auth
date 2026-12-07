# Roadmap

0.1.0 is brace-cms's admin sign-in as a library. What a second user, kvesto, needs comes next; each item is
additive.

- **Cookie sessions with CSRF protection**, for browser apps that call the API directly (a `tokenOf` / `setSession`
  option on `createAuth`).
- **A table-names option.** kvesto already has a `users` table of its own.
- **An `onAccountCreated` hook**, for what an app does after an account exists, such as a workspace membership.
- **An OpenAPI fragment** of the routes, to merge into an app's own document.
- **Email texts the app can override**; today they are fixed English.
- **`brace-auth/client`**: typed fetch helpers for admin apps.
- **`brace-auth/svelte`**: login, accept-invite, reset and two-factor components, with the app's own strings and CSS
  variables.
- **Visitor accounts** (sign-up, verification, profile) as a second router on the same realm model; they are in
  brace-cms today.
- **Tests on better-sqlite3 and Node 20**, which `Db` allows but CI does not run yet.
