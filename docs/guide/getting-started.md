# Getting started

This page installs brace-auth, mounts it in a Hono app, and signs in for the first time with `curl`.

## Requirements

- A database: SQLite, Postgres or MySQL. For SQLite, Node 22.13 or later with `node:sqlite`, or Node 20 or later with
  better-sqlite3; brace-auth itself never imports either, so it runs where your connection does. Postgres and
  MySQL go through [Drizzle](database.md#the-connection). This page uses SQLite.
- An ES module project (`"type": "module"`).
- `hono` 4.12 or later, including 5.

## Install

```sh
npm install brace-auth hono
```

Three packages are optional, and are loaded only when you use the feature:

```sh
npm install @simplewebauthn/server   # passkeys
npm install oauth4webapi             # sign-in with providers
npm install drizzle-orm@rc           # Postgres, MySQL, or a Drizzle schema of the tables
```

Drizzle has to be 1.0, from rc.6. Until 1.0 is out, npm's `latest` is an earlier version, so ask for the tag `rc`.

## A first server

```ts
import { DatabaseSync } from 'node:sqlite';
import { Hono } from 'hono';
import { bearer, createTables } from 'brace-auth';
import { createAuth } from 'brace-auth/hono';

const db = new DatabaseSync(process.env.DB_PATH ?? 'app.db');
db.exec('PRAGMA foreign_keys = ON');
await createTables(db);

const auth = createAuth(db, {
  issuer: 'My App',
  me: () => ({}),
  newAccount: () => ({}),
});

const app = new Hono();
app.route('/auth', auth.routes);

// your own routes check the session the same way
app.get('/private', async (c) => {
  const user = await auth.userForToken(bearer(c.req.header('authorization')) ?? '');
  return user ? c.json({ hello: user.email }) : c.json({ error: 'unauthorized' }, 401);
});

export default app;
```

`createTables` makes the tables if they are not there, and `PRAGMA foreign_keys = ON` makes deleting an account
delete its sessions and passkeys too. `createAuth` returns the Hono `routes` to mount, and the functions your own
code uses, such as `userForToken`. Whatever reads or writes the database returns a promise, on every database, so
those calls are awaited.

The three options here are the required ones:

- `issuer` is the name an authenticator app shows for the account.
- `me` adds to what `GET /auth/me` answers. Return `{}` for nothing.
- `newAccount` decides what a new account gets. Return `{}` for nothing, or `null` to refuse. See
  [Hooks](hooks.md#newaccounthow).

To serve it, any Hono adapter works. With Node:

```sh
npm install @hono/node-server
```

```ts
import { serve } from '@hono/node-server';
import app from './app.ts';

serve({ fetch: app.fetch, port: 3000 });
```

## The first requests

The app has no users, so the first person to ask sets up the first account.

```sh
curl localhost:3000/auth/status
# {"setupRequired":true}

curl -X POST localhost:3000/auth/setup \
  -H 'content-type: application/json' \
  -d '{"email":"ana@example.com","password":"correct horse"}'
# {"token":"…","user":{"id":"…","email":"ana@example.com"}}
```

Setup works once: after the first account it answers `409 setup_done`. Passwords take 8 to 200 characters.

The token goes in an `Authorization` header:

```sh
curl localhost:3000/private -H 'authorization: Bearer <token>'
# {"hello":"ana@example.com"}

curl localhost:3000/auth/me -H 'authorization: Bearer <token>'
# {"user":{…},"twoFactor":{"enabled":false,"required":false}}
```

Logging in again later:

```sh
curl -X POST localhost:3000/auth/login \
  -H 'content-type: application/json' \
  -d '{"email":"ana@example.com","password":"correct horse"}'
```

## Next

- [Sessions](sessions.md) explains the token.
- [Invites and links](invites-and-links.md) adds more people.
- [Hooks](hooks.md) is every option you can pass.
- [Recipes](recipes.md#add-roles-through-newaccount) adds a role to each account.
