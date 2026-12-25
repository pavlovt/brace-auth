import { DatabaseSync } from 'node:sqlite';
import { Hono } from 'hono';
import { beforeEach, describe, expect, it } from 'vitest';
import { createTables, totp } from '../src/index.ts';
import { bearerSession, cookieSession, createAuth, type CookieSessionOptions } from '../src/hono.ts';

type User = { id: string; email: string };

let db: DatabaseSync;
const ana = { email: 'ana@example.com', password: 'correct horse' };

/** An app whose sessions are in a cookie, with a route of its own behind the same check. */
function build(options?: CookieSessionOptions) {
	const session = cookieSession(options);
	const auth = createAuth<User>(db, { issuer: 'Test App', me: () => ({}), newAccount: () => ({}), session });
	const app = new Hono();
	app.route('/auth', auth.routes);
	app.post('/notes', async (c) => {
		if (auth.session.refuses?.(c)) return c.json({ error: 'cross_site' }, 403);
		return await auth.userOf(c) ? c.json({ ok: true }, 201) : c.json({ error: 'unauthorized' }, 401);
	});
	return { app, auth };
}

const call = (app: Hono, method: string, path: string, body?: unknown, headers: Record<string, string> = {}) =>
	app.request(`http://app.test${path}`, {
		method,
		headers: { host: 'app.test', ...(body === undefined ? {} : { 'content-type': 'application/json' }), ...headers },
		body: body === undefined ? undefined : JSON.stringify(body),
	});

/** The cookie a response sets, as a browser would send it back. */
const cookieOf = (response: Response) => (response.headers.get('set-cookie') ?? '').split(';')[0];

beforeEach(async () => {
	db = new DatabaseSync(':memory:');
	db.exec('PRAGMA foreign_keys = ON');
	await createTables(db);
});

describe('cookie sessions', () => {
	it('keeps the token in an HttpOnly cookie and out of the answer', async () => {
		const { app } = build();
		const setup = await call(app, 'POST', '/auth/setup', ana);
		expect(setup.status).toBe(201);
		const body = (await setup.json()) as Record<string, unknown>;
		expect(body).toEqual({ user: { id: expect.any(String), email: ana.email } });
		const set = setup.headers.get('set-cookie') ?? '';
		expect(set).toMatch(/^session=[A-Za-z0-9_-]{43};/);
		expect(set).toContain('HttpOnly');
		expect(set).toContain('SameSite=Lax');
		expect(set).toContain('Path=/');
		expect(set).not.toContain('Secure');

		const cookie = cookieOf(setup);
		expect((await call(app, 'GET', '/auth/me', undefined, { cookie })).status).toBe(200);
		expect((await call(app, 'GET', '/auth/me')).status).toBe(401);

		const out = await call(app, 'POST', '/auth/logout', undefined, { cookie });
		expect(out.status).toBe(204);
		expect(out.headers.get('set-cookie')).toMatch(/^session=;.*Max-Age=0/);
		expect((await call(app, 'GET', '/auth/me', undefined, { cookie })).status).toBe(401);
	});

	it('marks the cookie Secure over HTTPS, and takes the name, path and SameSite it is given', async () => {
		const { app } = build({ name: 'sid', path: '/api', sameSite: 'Strict' });
		const setup = await app.request('https://app.test/auth/setup', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(ana) });
		const set = setup.headers.get('set-cookie') ?? '';
		expect(set).toMatch(/^sid=/);
		expect(set).toContain('Path=/api');
		expect(set).toContain('SameSite=Strict');
		expect(set).toContain('Secure');
		const behindProxy = await call(app, 'POST', '/auth/login', ana, { 'x-forwarded-proto': 'https' });
		expect(behindProxy.headers.get('set-cookie')).toContain('Secure');
	});

	it('sets the cookie at the end of the code step, not with the ticket', async () => {
		const { app } = build();
		const cookie = cookieOf(await call(app, 'POST', '/auth/setup', ana));
		const made = (await (await call(app, 'POST', '/auth/two-factor/setup', undefined, { cookie })).json()) as { secret: string };
		const secret = Buffer.from((db.prepare('SELECT totp_secret FROM users').get() as { totp_secret: string }).totp_secret, 'base64');
		expect(made.secret).toBeTruthy();
		const step = Math.floor(Date.now() / 30_000);
		const enabled = await call(app, 'POST', '/auth/two-factor/enable', { code: totp(secret, step - 1), password: ana.password }, { cookie });
		expect(enabled.status).toBe(200);

		const login = await call(app, 'POST', '/auth/login', ana);
		expect(login.headers.get('set-cookie')).toBeNull();
		const { ticket } = (await login.json()) as { ticket: string };
		const done = await call(app, 'POST', '/auth/login/code', { ticket, code: totp(secret, step) });
		expect(done.status).toBe(200);
		expect(await done.json()).toEqual({ user: { id: expect.any(String), email: ana.email } });
		expect((await call(app, 'GET', '/auth/me', undefined, { cookie: cookieOf(done) })).status).toBe(200);
	});

	it('refuses a request that another site started', async () => {
		const { app } = build();
		const cookie = cookieOf(await call(app, 'POST', '/auth/setup', ana));
		const post = (headers: Record<string, string>) => call(app, 'POST', '/notes', {}, { cookie, ...headers });

		// the app's own page, as a current browser and as an older one say it
		expect((await post({ 'sec-fetch-site': 'same-origin', origin: 'http://app.test' })).status).toBe(201);
		expect((await post({ origin: 'http://app.test' })).status).toBe(201);
		// typed into the address bar, and a client that is not a browser
		expect((await post({ 'sec-fetch-site': 'none' })).status).toBe(201);
		expect((await post({})).status).toBe(201);

		const foreign: Record<string, string>[] = [
			{ 'sec-fetch-site': 'cross-site', origin: 'https://evil.test' },
			{ 'sec-fetch-site': 'same-site', origin: 'http://other.app.test' },
			{ origin: 'https://evil.test' },
			{ origin: 'null' },
			// the header a page cannot set wins over the one it could forge through a redirect
			{ 'sec-fetch-site': 'cross-site', origin: 'http://app.test' },
		];
		for (const headers of foreign) {
			const refused = await post(headers);
			expect(refused.status, JSON.stringify(headers)).toBe(403);
			expect(await refused.json()).toEqual({ error: 'cross_site' });
		}
		// the library's own routes hold the same line, the login included
		expect((await call(app, 'POST', '/auth/logout', undefined, { cookie, origin: 'https://evil.test' })).status).toBe(403);
		expect((await call(app, 'POST', '/auth/login', ana, { origin: 'https://evil.test' })).status).toBe(403);
		// reading changes nothing, so it is never refused here
		expect((await call(app, 'GET', '/auth/me', undefined, { cookie, 'sec-fetch-site': 'cross-site' })).status).toBe(200);
	});

	it('lets the origins it is given through, and no other', async () => {
		const { app } = build({ origins: ['https://admin.test'] });
		const cookie = cookieOf(await call(app, 'POST', '/auth/setup', ana));
		expect((await call(app, 'POST', '/notes', {}, { cookie, 'sec-fetch-site': 'cross-site', origin: 'https://admin.test' })).status).toBe(201);
		expect((await call(app, 'POST', '/notes', {}, { cookie, 'sec-fetch-site': 'cross-site', origin: 'https://admin.test.evil.test' })).status).toBe(403);
	});

	it('takes a bearer token too, without the cross-site check, unless that is turned off', async () => {
		const { app } = build();
		const token = cookieOf(await call(app, 'POST', '/auth/setup', ana)).split('=')[1];
		const authorization = `Bearer ${token}`;
		expect((await call(app, 'POST', '/notes', {}, { authorization, origin: 'https://evil.test' })).status).toBe(201);
		// a header that is not a bearer token does not open the door for the cookie
		expect((await call(app, 'POST', '/notes', {}, { cookie: `session=${token}`, authorization: 'Basic abc', origin: 'https://evil.test' })).status).toBe(403);

		db.exec('DELETE FROM sessions; DELETE FROM users');
		const strict = build({ header: false });
		const again = cookieOf(await call(strict.app, 'POST', '/auth/setup', ana)).split('=')[1];
		expect((await call(strict.app, 'GET', '/auth/me', undefined, { authorization: `Bearer ${again}` })).status).toBe(401);
		expect((await call(strict.app, 'POST', '/notes', {}, { authorization: `Bearer ${again}`, cookie: `session=${again}`, origin: 'https://evil.test' })).status).toBe(403);
	});
});

describe('bearer sessions', () => {
	it('are the default: the token is in the answer and no cookie is set', async () => {
		const auth = createAuth<User>(db, { issuer: 'Test App', me: () => ({}), newAccount: () => ({}) });
		expect(auth.session).toBe(bearerSession);
		const app = new Hono().route('/auth', auth.routes);
		const setup = await call(app, 'POST', '/auth/setup', ana, { origin: 'https://elsewhere.test' });
		expect(setup.status).toBe(201);
		expect(setup.headers.get('set-cookie')).toBeNull();
		const { token } = (await setup.json()) as { token: string };
		expect(token).toMatch(/^[A-Za-z0-9_-]{43}$/);
		const request = new Request('http://app.test/x', { headers: { authorization: `Bearer ${token}` } });
		const probe = new Hono().get('/x', async (c) => c.json({ token: auth.tokenOf(c), email: (await auth.userOf(c))?.email }));
		expect(await (await probe.request(request)).json()).toEqual({ token, email: ana.email });
	});
});
