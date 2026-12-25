import { DatabaseSync } from 'node:sqlite';
import { Hono } from 'hono';
import { expect, it } from 'vitest';
import { bearer, createTables } from '../src/index.ts';
import { createAuth } from '../src/hono.ts';

// the example of the README, with an in-memory database
it('runs the README example', async () => {
	const db = new DatabaseSync(':memory:');
	db.exec('PRAGMA foreign_keys = ON');
	await createTables(db);

	const auth = createAuth(db, {
		issuer: 'My App',
		me: () => ({}),
		newAccount: () => ({}),
	});

	const app = new Hono();
	app.route('/auth', auth.routes);
	app.get('/private', async (c) => {
		const user = await auth.userForToken(bearer(c.req.header('authorization')) ?? '');
		return user ? c.json({ hello: user.email }) : c.json({ error: 'unauthorized' }, 401);
	});

	expect((await app.request('/private')).status).toBe(401);
	const setup = await app.request('/auth/setup', {
		method: 'POST',
		headers: { 'content-type': 'application/json' },
		body: JSON.stringify({ email: 'ana@example.com', password: 'correct horse' }),
	});
	const { token } = (await setup.json()) as { token: string };
	const res = await app.request('/private', { headers: { authorization: `Bearer ${token}` } });
	expect(await res.json()).toEqual({ hello: 'ana@example.com' });
});
