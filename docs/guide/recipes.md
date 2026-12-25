# Recipes

Short answers to things you will want to do. Each uses only what is in the other guides.

## Add roles through `newAccount`

The library has no roles. Add a column, name it, and give a value for each way an account can be made.

```ts
db.exec(`ALTER TABLE users ADD COLUMN role TEXT NOT NULL DEFAULT 'viewer' CHECK (role IN ('admin', 'editor', 'viewer'))`);

type User = { id: string; email: string; role: 'admin' | 'editor' | 'viewer' };

const auth = createAuth<User>(db, {
  issuer: 'My App',
  columns: ['role'],
  me: (user) => ({ canPublish: user.role !== 'viewer' }),
  newAccount: (how) => {
    if (how.via === 'setup') return { role: 'admin' };
    if (how.via === 'invite') return { role: String(how.data.role ?? 'viewer') };
    return null;
  },
});
```

Check it where you protect routes:

```ts
import type { MiddlewareHandler } from 'hono';

const needs = (role: User['role']): MiddlewareHandler<{ Variables: { user: User } }> => async (c, next) => {
  const user = await auth.userOf(c);
  if (!user) return c.json({ error: 'unauthorized' }, 401);
  if (user.role !== role && user.role !== 'admin') return c.json({ error: 'forbidden' }, 403);
  c.set('user', user);
  await next();
};
app.post('/api/pages', needs('editor'), handler);
```

An invite carries the role: `invites.issue(email, { role: 'editor' })`. Check on your side that whoever makes the
invite may give that role. The library does not know.

## Send email

`links.send` and your own invites need a transport. Any will do; the library only wants a function:

```ts
import nodemailer from 'nodemailer';

const transport = nodemailer.createTransport(process.env.SMTP_URL);
const send = (to: string, subject: string, text: string) =>
  transport.sendMail({ from: 'My App <no-reply@example.com>', to, subject, text });
```

It returns the promise, so when an email of the library fails, [`links.onError`](hooks.md#linkssendto-subject-text)
hears of it.

Use the same `send` for the invite link:

```ts
const { token } = await invites.issue(email, { role }, { createdBy: admin.email });
await send(email, 'You are invited', `Open this link to choose a password:\n\n${appUrl}/invite?token=${token}\n`);
```

## Keep an audit log

`onEvent` is told everything that matters. Write it to a table:

```ts
db.exec(`CREATE TABLE IF NOT EXISTS audit (at TEXT, action TEXT, actor TEXT, subject_id TEXT, details TEXT)`);
const write = db.prepare('INSERT INTO audit VALUES (?, ?, ?, ?, ?)');

onEvent: (c, e) =>
  void write.run(new Date().toISOString(), e.action, e.actor ?? null, e.subjectId ?? null, e.details ? JSON.stringify(e.details) : null),
```

If you log only some requests, keep every event with `e.always` anyway: those are the tries at a login, which a log
of logins is for. `auth.login_failed` is written for every try, before it is checked; see
[`onEvent`](hooks.md#oneventc-event).

## Use better-sqlite3

Its connection has the shape `node:sqlite`'s has, so nothing changes but the connection:

```ts
import Database from 'better-sqlite3';

const db = new Database('app.db');
db.pragma('foreign_keys = ON');
await createTables(db);
```

The library never binds a boolean, which better-sqlite3 refuses. Do not pass one from `newAccount` either: use `1`
and `0`.

## Use Postgres or MySQL

Give the library your Drizzle database through `fromDrizzle`; the rest of the app is the same:

```ts
import { drizzle } from 'drizzle-orm/mysql2';
import { createTables, databaseLimits } from 'brace-auth';
import { fromDrizzle } from 'brace-auth/drizzle';
import { createAuth } from 'brace-auth/hono';

const db = fromDrizzle(drizzle(process.env.DATABASE_URL!));
await createTables(db);

const auth = createAuth(db, {
  issuer: 'My App',
  me: () => ({}),
  newAccount: () => ({}),
  // a server with a database of its own usually runs as several processes: share the limits
  limits: databaseLimits(db),
});
await auth.ready;
```

To make the tables with drizzle-kit instead of `createTables`, see
[Database](database.md#with-drizzles-migrations).

## Run behind a proxy

Behind a proxy every request comes from the proxy's address, so the limit per address would count everyone as one.
Pass `addressOf` and read the header your proxy sets; see [`addressOf`](hooks.md#addressofc). The lock after failed
logins is per email and does not need it.

## Make the first account

An empty database answers `{ "setupRequired": true }` on `GET /auth/status`. Your first-run page then calls
`POST /auth/setup` with an email and a password, which makes the account through `newAccount({ via: 'setup' })` and
logs it in. Once there is any account, `setup` answers `409 setup_done`. Setup is open to whoever gets there first, so
do it before the site is public.

## End every session of a user

```ts
await auth.revokeOtherSessions(user.id);
```

It ends every session of the account and any login that was waiting for its code. A changed role needs none of this:
the account is read on every request, so the new role applies from the next one. To shut someone out, use
[`ban`](admin.md#banning): ending the sessions does not stop them from signing in again or from using their API
keys.

## Remove someone

```ts
await auth.removeAccount(user.id);
```

It removes the account with its sessions, passkeys, linked providers, API keys and pending links. To shut someone out
and keep the account, [ban it](admin.md#banning).

## Test your app

Use an in-memory database and call the routes directly with Hono's `request`:

```ts
const db = new DatabaseSync(':memory:');
db.exec('PRAGMA foreign_keys = ON');
await createTables(db);
const app = new Hono().route('/auth', createAuth(db, { /* … */ }).routes);

const made = await app.request('/auth/setup', {
  method: 'POST',
  headers: { 'content-type': 'application/json' },
  body: JSON.stringify({ email: 'a@example.com', password: 'a long password' }),
});
const { token } = await made.json();
```

Hashing a password takes a moment, so a test with many logins is slower than you might expect. Make one account and
reuse its token.
