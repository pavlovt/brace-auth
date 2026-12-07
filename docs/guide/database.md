# Database

brace-auth keeps its accounts, sessions and tokens in your SQLite database. This page covers what it needs from the
connection, the tables it uses, and how realms name them.

## The connection

The library talks to SQLite through a small interface, `Db`:

```ts
type Db = {
  prepare(sql: string): {
    run(...params: SqlValue[]): { changes: number | bigint };
    get(...params: SqlValue[]): unknown;
    all(...params: SqlValue[]): unknown[];
  };
  exec(sql: string): void;
};
```

`DatabaseSync` from `node:sqlite` and `Database` from better-sqlite3 both fit, and so does anything else with those
four methods. brace-auth never imports either package, so Node 20, which has no `node:sqlite`, works with
better-sqlite3.

A statement parameter is a `SqlValue`: a string, a number, a bigint, `null` or a `Uint8Array`. The library never
binds a boolean, because better-sqlite3 throws on one. If you wrap the connection, keep that in mind.

Turn on foreign keys on your connection (`PRAGMA foreign_keys = ON`). Sessions, passkeys and invites for a
password reset point at the account and are deleted with it only when it is on.

## The tables

`createTables(db)` makes these tables, each `IF NOT EXISTS`, so it is safe to run on every start:

| Table | Holds |
| --- | --- |
| `users` | The accounts: `id`, `email` (unique), `password_hash`, `created_at`, and the two-factor columns `totp_secret`, `totp_enabled_at`, `totp_step` and `backup_codes`. |
| `sessions` | One row per login: the SHA-256 of the token, the user, and when it expires. |
| `invites` | Invites and reset invites: the hash of the token, the email, an optional user (for a reset), who made it, when it expires, and the JSON `data` the app asked it to carry. |
| `auth_tokens` | Single-use tokens for password reset and magic links, by hash, with a kind and an expiry. |
| `auth_flows` | Sign-in flows with a provider that were started and not yet answered, for 10 minutes. |
| `identities` | Which provider account is linked to which user. |
| `passkeys` | The public keys of passkeys, with a counter and when each was last used. |

Tokens are stored only as hashes, so a copy of the database cannot be used to sign in.

## Your own columns

`users` has no columns of the app's own, such as a role. Add them, and name them in `columns` so the library reads
them into every user:

```ts
db.exec("ALTER TABLE users ADD COLUMN role TEXT NOT NULL DEFAULT 'member'");

const auth = createAuth<{ id: string; email: string; role: string }>(db, {
  columns: ['role'],
  newAccount: () => ({ role: 'member' }),
  // …
});
```

The columns a new account gets come from [`newAccount`](hooks.md#newaccounthow), which runs when the row is made. A
default in the table is only a fallback, and the library never relies on it.

## Migrations

`createTables` only creates what is missing. It does not change a table that already exists. If you use a table
that an older version of your app made, check it against the list above. A later release of brace-auth that needs a
new column will say so in its changelog.

## Realms

A realm is one kind of account and where its rows live:

```ts
type Realm = {
  accounts: string;   // 'users'
  sessions: string;   // 'sessions'
  passkeys: string;   // 'passkeys'
  idColumn: string;   // 'user_id'
  subject: string;    // 'user'
  event: { prefix: string; realm: string };
};
```

`userRealm` is the one the routers use: the tables above. The pieces that take a realm, `createTwoFactor` and
`createPasskeys`, can serve a second kind of account too, with tables of its own. brace-cms does that for the
visitors of a site.

The check constraints of `auth_tokens` and `identities` name the subjects `user` and `visitor`. A realm with another
subject needs those constraints changed.
