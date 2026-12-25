# Design

## Where it comes from

brace-auth is the sign-in code of brace-cms, moved out so that another admin (kvesto's) can use it. The move kept
every response and table of brace-cms the same, so the library's tables are brace-cms's tables.

## Realms

A *realm* is one kind of account and where its rows live: `accounts`, `sessions` and `passkeys` tables, the column
that points from a passkey to its account, the subject name used in `auth_tokens` and `identities`, and how its audit
events are named. brace-cms has two: admin users (`userRealm`) and site visitors. The routers for the user realm
are in the library; the visitor routes stay in brace-cms, but share the library's two-factor, token and passkey code
by passing their own realm.

## Tables

`users`, `sessions`, `invites`, `auth_tokens`, `auth_flows`, `identities` and `passkeys`, named as brace-cms names
them, and `auth_api_keys`, `auth_tickets` and `auth_limits`, which came later. They are said once, in `tables` of
`db.ts`, as kinds of column; `createTables` writes them in the dialect of the database, and the Drizzle schemas
repeat them by hand so their columns are typed. A test compares the two. The library never makes a
table the app didn't ask for: only `createTables` and `upgradeTables` do; an app with its own `users` table can make
the same columns itself.

An invite keeps what the app wants carried in a JSON `data` column. brace-cms stores `{ role }` there.

## Accounts are made when the row is made

`users.role` in brace-cms is `NOT NULL DEFAULT 'admin'`. A hook that ran after the insert would make admins whenever
it failed or was forgotten, so `newAccount(how)` runs first and returns the app's columns, and the row is inserted
with them. Returning `null` refuses: `403 refused` for setup, invites and sign-up, `no_account` for a provider.

## Sessions are bearer tokens

A login returns a random token; only its SHA-256 is stored. That is what brace-cms's admin does, from its own
server, so no cookie or CSRF defence is involved. Browser apps that call the API directly use `cookieSession()`,
which keeps the same token in an `HttpOnly` cookie and refuses requests that other sites start.

## Nothing is made before it is proved

A sign-up with verification does not insert an account and mark it unverified. The password's hash waits with the
emailed token, and the row is made when the link is opened and the password is given again. So there is no column that says whether an email was
checked, no unverified accounts to clean up, and nobody can hold an address that is not theirs. A new email address
works the same way: the account keeps the old one until the link sent to the new one is opened.

## What an admin does is not a route

Banning, impersonating and removing an account are functions of `auth`. The library does not know who is an admin,
so it cannot guard such routes; the app calls the functions from its own, behind its own check.

## Storage interface

`Db` is `all`, `run` and `transaction`, each returning a promise, and a `dialect`. Postgres and MySQL answer later,
so there is one asynchronous code path for the three databases instead of a synchronous one for SQLite beside it;
on SQLite the promises are settled at once. `sqlite()` makes a `Db` from a `node:sqlite` or better-sqlite3
connection, which both have the shape it needs, so the library imports neither. Two differences to keep in mind:
better-sqlite3 throws on a boolean parameter, so none is ever bound; and `node:sqlite` rows have a null prototype,
so rows are read by property, never by prototype methods.

**Drizzle carries the statements, it does not write them.** Drizzle's builders for SQLite, Postgres and MySQL are
three APIs, so writing the queries with them would mean three copies. The statements are SQL, written once in what
the dialects share, with `?` for each value; `fromDrizzle` hands them to whichever Drizzle database it was given.
What differs is kept to a few places: the upsert of the limiter, which has no common spelling; reading back what a
statement wrote, where MySQL has no `RETURNING`; taking a lock; and the column types of `createTables` and how the
columns of a table are read.

**Used once, without `RETURNING`.** A token, a ticket, an invite, a backup code and a passkey's counter are each
used up by one `DELETE` or `UPDATE` whose `WHERE` holds the condition, and whoever's statement changed a row has it.
That is the same on every database and needs no lock.

**A transaction on SQLite spans awaits.** A `node:sqlite` or better-sqlite3 connection is synchronous and shared with the app, so while a
transaction of the library is open, every other statement made through the library waits for it. A transaction
awaits nothing but the database, so on SQLite it is over within the turn of the event loop that began it, and
nothing of the app's can come in between. One gate serves every such connection of the process: a second
connection to the same file would otherwise wait, synchronously, for a transaction that cannot go on. libSQL
through Drizzle is not synchronous: it gets a transaction of Drizzle's, as Postgres does, and a gate of its own for
each Drizzle database.

**The first account is made behind a lock.** On SQLite a transaction is alone. On Postgres and MySQL two of them
could both see no users and both make one, so the setup first takes a row of `auth_limits` for writing, and the
second waits there until the first is done.

## What is kept between two steps

The ticket of the two-factor code step and the challenge of a passkey are rows of `auth_tickets`, by their hash, for
five minutes. They were in the memory of the process once, which tied both steps of a login to one process.

## Optional peers

`@simplewebauthn/server` and `oauth4webapi` are loaded with `import(name)` where `name` is a variable, so bundlers
don't look for them, and only when passkeys or providers are used. Both fakes in the tests (`WebAuthn`, `OAuthClient`)
are the seam: the protocol code is theirs, the bookkeeping is the library's.

## What is not here

Roles and permissions, workspaces, profile fields, where the audit log is stored, and how mail is sent. The app
passes hooks for each.
