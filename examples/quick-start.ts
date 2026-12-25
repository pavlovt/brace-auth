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
