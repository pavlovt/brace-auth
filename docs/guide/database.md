# Database

brace-auth keeps its accounts, sessions and tokens in your database: SQLite, Postgres or MySQL. This page covers
which connections it takes, the tables it uses, how to keep them with Drizzle, and how realms name them.

## The connection

Every maker of the library (`createAuth`, `createTokens`, `createInvites`, `databaseLimits` and the others) takes a
`Database` as its first argument. That is one of two things.

**A SQLite connection**, as it is. `DatabaseSync` from `node:sqlite` and `Database` from better-sqlite3 both fit, and
the library imports neither:

```ts
import { DatabaseSync } from 'node:sqlite';
import { createTables } from 'brace-auth';

const db = new DatabaseSync('app.db');
db.exec('PRAGMA foreign_keys = ON');
await createTables(db);
```

**A `Db`**, the small interface the library runs on. `fromDrizzle` of `brace-auth/drizzle` makes one from a
[Drizzle](https://orm.drizzle.team) database of any of the three dialects, on any driver Drizzle has:

```ts
import { drizzle } from 'drizzle-orm/node-postgres';
import { createTables } from 'brace-auth';
import { fromDrizzle } from 'brace-auth/drizzle';
import { createAuth } from 'brace-auth/hono';

const orm = drizzle(process.env.DATABASE_URL!);
const db = fromDrizzle(orm);

await createTables(db);
const auth = createAuth(db, { /* … */ });
```

| Database | How | Tested on |
| --- | --- | --- |
| SQLite | the connection itself, or `fromDrizzle` | `node:sqlite`, better-sqlite3, and Drizzle on better-sqlite3 and libSQL |
| Postgres | `fromDrizzle` | Drizzle on node-postgres (Postgres 17) and on PGlite |
| MySQL | `fromDrizzle` | Drizzle on mysql2 (MySQL 8.4) |

Drizzle is the way to Postgres and MySQL, and one way to SQLite. It is an optional peer dependency (1.0, from rc.6: `npm install drizzle-orm@rc` until 1.0 is npm's `latest`):
an app on a plain SQLite connection never loads it. The library does not use Drizzle's query builder. Its statements
are plain SQL, written once in what the three dialects share, and run through the connection or the pool your Drizzle
database already has. The same Drizzle database always gives the same `Db`.

`Db` is four members, so a database with no Drizzle driver can be given one by hand:

```ts
type Db = {
  dialect: 'sqlite' | 'postgres' | 'mysql';
  all(sql: string, params: SqlValue[]): Promise<Record<string, unknown>[]>;
  run(sql: string, params: SqlValue[]): Promise<{ changes: number }>;
  transaction<T>(fn: () => Promise<T>): Promise<T>;
};
```

Statements mark each value with `?`. Every statement made through the `Db` while `transaction`'s function runs must
be part of that transaction, and a transaction asked for inside one is part of the outer one. A `SqlValue` is a
string, a number, a bigint, `null` or a `Uint8Array`: never a boolean, which better-sqlite3 refuses.

### Everything is asynchronous

Because Postgres and MySQL answer later, everything that reads or writes the database returns a promise, on SQLite
too: `await auth.userOf(c)`, `await invites.issue(…)`, `await createTables(db)`. `createAuth` itself returns at once.
It checks in the background that the database has every column it needs; `await auth.ready` at the start says so
before the first request does, and a request made before it is settled waits for it.

### SQLite

Turn on foreign keys on your connection (`PRAGMA foreign_keys = ON`). Sessions, passkeys, API keys and invites for
a password reset point at the account. When you delete a row of `users` yourself, they go with it only when it is
on; `auth.removeAccount` removes them either way.

While a transaction of the library runs on a SQLite connection, every other statement made through the library waits
for it to end. Your own statements on the same connection do not go through the library, so do not start a
transaction of your own in the middle of a request and then await a call to the library inside it, unless you mean
the library's writes to be part of it: `auth.removeAccount`, for one, joins a transaction you began on the connection.
That is so for `node:sqlite` and better-sqlite3. libSQL through Drizzle is like Postgres below.

### Postgres and MySQL

The library's transactions are its own: a statement of yours in a Drizzle transaction is not part of them, and a call
to the library inside your transaction runs outside it, on another connection of the pool.

On MySQL, every short text column (ids, hashes, emails, names) is compared byte for byte (`utf8mb4_bin`, and
`ascii_bin` for ids and hashes), as SQLite and Postgres compare. The long ones, such as `password_hash` and `data`,
are never compared and have the database's default. MySQL's usual collations do not: to them an email with an accent is the same as one without.
Keep that if you write the tables yourself.

## The tables

`await createTables(db)` makes these tables in the dialect of the database, each `IF NOT EXISTS`, and adds the
columns a table of an earlier version lacks, so it is safe to run on every start:

| Table | Holds |
| --- | --- |
| `users` | The accounts: `id`, `email` (unique), `password_hash`, `created_at`, and the two-factor columns `totp_secret`, `totp_enabled_at`, `totp_step` and `backup_codes`, and `banned_at` and `ban_reason`. |
| `sessions` | One row per login: the SHA-256 of the token, the user, when it expires, an `id`, when it started and was last used, the browser and address it started from, and who is impersonating. |
| `invites` | Invites and reset invites: the hash of the token, the email, an optional user (for a reset), who made it, when it expires, and the JSON `data` the app asked it to carry. |
| `auth_tokens` | Single-use tokens for password reset, magic links, sign-in codes, sign-ups and new email addresses, by hash, with a kind and an expiry. |
| `auth_tickets` | What a login keeps between its two steps: the ticket of the two-factor code step and the challenge a passkey answers, by hash, for five minutes. |
| `auth_flows` | Sign-in flows with a provider that were started and not yet answered, for 10 minutes. |
| `identities` | Which provider account is linked to which user. |
| `passkeys` | The public keys of passkeys, with a counter and when each was last used. |
| `auth_api_keys` | [API keys](api-keys.md): the hash of the key, the user, a name, a hint, the app's `data`, and when it was last used and expires. |
| `auth_limits` | The counts of [`databaseLimits`](security.md#what-is-limited), when you use it, and the locks that let only one first account be made and keep an account from unlinking its last provider twice at once. |

Tokens are stored only as hashes; see [Security](security.md#what-is-stored) for what a copy of the database is
worth. Times are ISO 8601 strings in every dialect (but `auth_limits.reset_at`, a number of milliseconds), and JSON
is text, so a row reads the same wherever it lives.

`tableStatements(dialect)` gives the `CREATE` statements as text, for a migration you write yourself, and `tables`
is what they are made from: every table, column and index, once for the three dialects.

## With Drizzle's migrations

An app that keeps its schema with Drizzle does not call `createTables`. It adds the library's tables to its schema
and lets drizzle-kit make them with its own. There is one schema for each dialect:

```ts
// schema.ts
import { text } from 'drizzle-orm/pg-core';
import { authTables } from 'brace-auth/drizzle/pg';   // or /sqlite, or /mysql

// your own columns of `users` go in here, and are typed in your queries
export const { users, sessions, invites, authTokens, authTickets, authFlows, identities, passkeys, apiKeys, authLimits } = authTables({
  role: text('role').notNull().default('member'),
});
```

Then `users` is a Drizzle table like your own: `orm.select().from(users).where(eq(users.role, 'admin'))`. The schemas
say exactly what `createTables` makes, and a test in the library keeps the two alike. After an upgrade of brace-auth,
`drizzle-kit generate` writes the migration for whatever the new version added.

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

With a Drizzle schema, give the column to `authTables` as above instead of altering the table.

The columns a new account gets come from [`newAccount`](hooks.md#newaccounthow), which runs when the row is made. A
default in the table is only a fallback, and the library never relies on it.

## Migrations

`createTables` creates the tables that are missing and adds the columns that came with a later version. It never
changes or removes a column that is there, apart from the two changes below: the table of API keys is renamed, and
the `auth_limits` of 0.4 is made anew.

**From 0.5 to 0.6** the table of [API keys](api-keys.md) is called `auth_api_keys`, not `api_keys`: an app with
keys of its own is likely to have a table of that name, as brace-cms has, and the two cannot share it.
`createTables` and `upgradeTables` rename a table `api_keys` that has the library's columns, with its keys, and
leave any other table of that name alone. An app that makes the tables with Drizzle's migrations gets the new name
from `authTables()`; drizzle-kit asks whether the table was renamed, and it was. Nothing else changes.

**From 0.4 to 0.5** the library became asynchronous, which is the change to make in your code: every call that
touches the database now returns a promise.

```ts
// 0.4
createTables(db);
const user = auth.userOf(c);
const { token } = invites.issue(email, {});

// 0.5
await createTables(db);
const user = await auth.userOf(c);
const { token } = await invites.issue(email, {});
```

That covers `createTables`, `upgradeTables` and `missingColumns`; everything on `auth` except `routes`, `session` and
`tokenOf`; and every method of `createTokens`, `createInvites`, `createTwoFactor`, `createApiKeys` and
`databaseLimits`. The functions you give `createPasskeys` (`personById`, `sessionUser` and the others) may return a
promise, so `auth.accountById` still fits as it is. A missed `await` is usually a type error. One place it is not:
`if (auth.userOf(c))` was a check and is now always true, so search for the calls.

The rest of the upgrade:

- A SQLite database needs no step of its own. `createTables` (or `upgradeTables`, for an app that makes the tables
  itself) adds the new table `auth_tickets` and makes `auth_limits` anew, with other column names; its counts are
  lost, which unlocks whoever was locked out.
- `createAuth` no longer throws when the database lacks a column. `auth.ready` is refused instead, and so is every
  request. `await auth.ready` at the start if you want the old behaviour. A database that could not be reached is
  asked again by the next request, so a server that starts before its database recovers by itself.
- A `Db` you wrapped by hand, with `prepare` and `exec`, still fits when it is a SQLite connection: it needs `run`
  and `all` on its statements, and no longer `get`.
- `links.send` is no longer waited for or allowed to fail the request: a failure goes to `links.onError`, or to the
  console. [`links.compose`](hooks.md#linkscomposemail) is new, for emails in your own words.
- A wrong password, code or sign-in code is counted before it is checked instead of after, so tries made at once
  cannot all be checked. Nothing changes for one try at a time.
- A store of limits of your own, given as `limits`, needs a fourth function beside `hit`, `blocked` and `clear`:
  `undo(key)` takes back the last hit, and is called when a counted try turns out to be right. `createAuth` throws
  when it is missing. Each of the four may now return a promise.
- Sign-in codes by email and pending sign-ups that were on their way stay valid. A two-factor ticket or a passkey
  challenge that was in the memory of the old process is gone with it, as after any restart.
- New tables no longer have the check constraints that named the subjects `user` and `visitor`; tables that have
  them keep them.

**From 0.3 to 0.4**, `users` gets `banned_at` and `ban_reason`, `sessions` gets `id`, `created_at`, `last_used_at`,
`user_agent`, `address` and `impersonated_by`, and the tables `auth_api_keys` (called `api_keys` until 0.5.0) and `auth_limits` are new. Sessions that were
open stay open, and get an id and a start.

If your app makes these tables itself and does not call `createTables`, call `await upgradeTables(db)` before
`createAuth`: it adds the missing columns and tables, and makes the two changes named above. `await missingColumns(db)` gives
the list of what is missing, as `table.column`.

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
