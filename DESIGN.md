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
them. `auth_tokens.subject` and `identities.owner` are checked to be `user` or `visitor`. The library never makes a
table the app didn't ask for, apart from `createTables`; an app with its own `users` table can make the same columns
itself.

An invite keeps what the app wants carried in a JSON `data` column. brace-cms stores `{ role }` there.

## Accounts are made when the row is made

`users.role` in brace-cms is `NOT NULL DEFAULT 'admin'`. A hook that ran after the insert would make admins whenever
it failed or was forgotten, so `newAccount(how)` runs first and returns the app's columns, and the row is inserted
with them. Returning `null` refuses: `403 refused` for setup and invites, `no_account` for a provider.

## Sessions are bearer tokens

A login returns a random token; only its SHA-256 is stored. That is what brace-cms's admin does, from its own
server, so no cookie or CSRF defence is involved. Browser apps that call the API directly want cookie sessions with
CSRF protection, which come later (see the roadmap).

## Storage interface

`Db` is `prepare` and `exec`. `node:sqlite` and better-sqlite3 both have the shape, so the library does not import
either, and kvesto can pass the connection its Drizzle setup wraps. Two differences to keep in mind: better-sqlite3
throws on a boolean parameter, so none is ever bound; and `node:sqlite` rows have a null prototype, so rows are
read by property, never by prototype methods.

## Optional peers

`@simplewebauthn/server` and `oauth4webapi` are loaded with `import(name)` where `name` is a variable, so bundlers
don't look for them, and only when passkeys or providers are used. Both fakes in the tests (`WebAuthn`, `OAuthClient`)
are the seam: the protocol code is theirs, the bookkeeping is the library's.

## What is not here

Roles and permissions, workspaces, profile fields, where the audit log is stored, and how mail is sent. The app
passes hooks for each.
