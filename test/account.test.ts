import { DatabaseSync } from 'node:sqlite';
import { Hono } from 'hono';
import { beforeEach, describe, expect, it } from 'vitest';
import { breachedPassword, createInvites, createTables, createTokens, databaseLimits, missingColumns, secretBox, totp, upgradeTables } from '../src/index.ts';
import { cookieSession, createAuth, createOAuth, type AuthEvent, type AuthOptions } from '../src/hono.ts';

type User = { id: string; email: string; role: string };

let db: DatabaseSync;
let events: AuthEvent[];
let sent: { to: string; subject: string; text: string }[];

const ana = { email: 'ana@example.com', password: 'correct horse' };
const ben = { email: 'ben@example.com', password: 'battery staple' };
const key = 'a secret of the app, 32 chars or more';

function build(options: Partial<AuthOptions<User>> = {}, { mail = true }: { mail?: boolean } = {}) {
	const auth = createAuth<User>(db, {
		issuer: 'Test App',
		columns: ['role'],
		me: () => ({}),
		newAccount: (how) => ({ role: how.via === 'setup' ? 'admin' : 'member' }),
		links: mail
			? { tokens: createTokens(db), magic: true, codes: true, url: (kind, token) => `https://app.test/${kind}?token=${token}`, send: (to, subject, text) => sent.push({ to, subject, text }) }
			: undefined,
		addressOf: (c) => c.req.header('x-forwarded-for') ?? null,
		onEvent: (_c, e) => events.push(e),
		changeEmail: true,
		...options,
	});
	const app = new Hono();
	app.route('/auth', auth.routes);
	return { app, auth };
}

const call = (app: Hono, method: string, path: string, body?: unknown, token?: string, headers?: Record<string, string>) =>
	app.request(path, {
		method,
		headers: { ...(body === undefined ? {} : { 'content-type': 'application/json' }), ...(token ? { authorization: `Bearer ${token}` } : {}), ...headers },
		body: body === undefined ? undefined : JSON.stringify(body),
	});

const json = async <T = any>(response: Response | Promise<Response>) => (await (await response).json()) as T;
const tokenIn = (text: string) => /token=([A-Za-z0-9_-]{43})/.exec(text)![1];
const setUp = async (app: Hono) => (await json<{ token: string; user: User }>(call(app, 'POST', '/auth/setup', ana)));

beforeEach(async () => {
	db = new DatabaseSync(':memory:');
	db.exec('PRAGMA foreign_keys = ON');
	await createTables(db);
	db.exec("ALTER TABLE users ADD COLUMN role TEXT NOT NULL DEFAULT 'member'");
	events = [];
	sent = [];
});

describe('limits in the database', () => {
	it('counts, blocks and clears like the limit in memory', async () => {
		const limiter = databaseLimits(db)('test', { max: 2, windowMs: 60_000 });
		expect(await limiter.blocked('a')).toBe(0);
		expect(await limiter.hit('a')).toBe(0);
		expect(await limiter.hit('a')).toBe(0);
		expect(await limiter.blocked('a')).toBeGreaterThan(0);
		expect(await limiter.hit('a')).toBeGreaterThan(0);
		expect(await limiter.hit('b')).toBe(0);
		await limiter.clear('a');
		expect(await limiter.blocked('a')).toBe(0);
	});

	it('starts the window again when it has run out, and keeps names apart', async () => {
		const limits = databaseLimits(db);
		const short = limits('short', { max: 1, windowMs: 60_000 });
		await short.hit('a');
		expect(await short.hit('a')).toBeGreaterThan(0);
		expect(await limits('other', { max: 1, windowMs: 60_000 }).hit('a')).toBe(0);
		db.prepare('UPDATE auth_limits SET reset_at = ?').run(Date.now() - 1);
		expect(await short.blocked('a')).toBe(0);
		expect(await short.hit('a')).toBe(0);
	});

	it('keeps a row small whatever was sent as the key', async () => {
		const limiter = databaseLimits(db)('test', { max: 1, windowMs: 60_000 });
		const long = 'x'.repeat(100_000);
		await limiter.hit(long);
		expect(await limiter.blocked(long)).toBeGreaterThan(0);
		expect((db.prepare('SELECT max(length(id)) AS n FROM auth_limits').get() as { n: number }).n).toBeLessThan(120);
		await limiter.clear(long);
		expect(await limiter.blocked(long)).toBe(0);
	});

	it('locks a login for every process that shares the database', async () => {
		const one = build({ limits: databaseLimits(db) });
		const two = build({ limits: databaseLimits(db) });
		await setUp(one.app);
		for (let i = 0; i < 5; i++) expect((await call(one.app, 'POST', '/auth/login', { ...ana, password: 'nope nope' })).status).toBe(401);
		// another process, as after a restart: the lock is still there
		expect((await call(two.app, 'POST', '/auth/login', ana)).status).toBe(429);
	});
});

describe('tables of an earlier version', () => {
	it('are refused until they are upgraded, and open sessions get an id', async () => {
		const old = new DatabaseSync(':memory:');
		old.exec(`
			CREATE TABLE users (id TEXT PRIMARY KEY, email TEXT NOT NULL UNIQUE, password_hash TEXT NOT NULL, created_at TEXT NOT NULL, totp_secret TEXT, totp_enabled_at TEXT, totp_step INTEGER, backup_codes TEXT);
			CREATE TABLE sessions (token_hash TEXT PRIMARY KEY, user_id TEXT NOT NULL REFERENCES users (id) ON DELETE CASCADE, expires_at TEXT NOT NULL);
			INSERT INTO users (id, email, password_hash, created_at) VALUES ('u1', 'ana@example.com', '', '2026-01-01T00:00:00.000Z');
			INSERT INTO sessions VALUES ('h1', 'u1', '2099-01-31T00:00:00.000Z');
		`);
		expect(await missingColumns(old)).toContain('sessions.id');
		// said to whoever awaits `ready`, and to every request
		await expect(createAuth(old, { issuer: 'x', me: () => ({}), newAccount: () => ({}) }).ready).rejects.toThrow(/createTables/);
		// an app that makes the tables itself calls only this
		await upgradeTables(old);
		expect(await missingColumns(old)).toEqual([]);
		const row = old.prepare('SELECT id, created_at FROM sessions').get() as { id: string; created_at: string };
		expect(row.id).toMatch(/^[0-9a-f]{32}$/);
		expect(row.created_at).toBe('2099-01-01T00:00:00.000Z');
		// the tables that came later are made too
		expect(old.prepare("SELECT count(*) AS n FROM sqlite_master WHERE name IN ('auth_api_keys', 'auth_limits')").get()).toEqual({ n: 2 });
		// the rest of the tables, which this database never had; nothing that is there changes
		await createTables(old);
		await createAuth(old, { issuer: 'x', me: () => ({}), newAccount: () => ({}) }).ready;
	});
});

describe('sessions', () => {
	it('lists the open sessions, marks the current one, and ends one or all the others', async () => {
		const { app } = build();
		const first = await setUp(app);
		const second = await json<{ token: string }>(call(app, 'POST', '/auth/login', ana, undefined, { 'user-agent': 'Phone', 'x-forwarded-for': '10.0.0.2' }));
		const third = await json<{ token: string }>(call(app, 'POST', '/auth/login', ana));
		const list = await json<any[]>(call(app, 'GET', '/auth/sessions', undefined, second.token));
		expect(list).toHaveLength(3);
		const mine = list.find((s) => s.current);
		expect(mine).toMatchObject({ userAgent: 'Phone', address: '10.0.0.2', impersonatedBy: null });
		expect(mine).not.toHaveProperty('userId');
		const other = list.find((s) => !s.current);

		expect((await call(app, 'DELETE', `/auth/sessions/${other.id}`, undefined, second.token)).status).toBe(204);
		expect((await call(app, 'DELETE', `/auth/sessions/${other.id}`, undefined, second.token)).status).toBe(404);
		expect(await json<any[]>(call(app, 'GET', '/auth/sessions', undefined, second.token))).toHaveLength(2);

		expect((await call(app, 'DELETE', '/auth/sessions', undefined, second.token)).status).toBe(204);
		expect((await call(app, 'GET', '/auth/me', undefined, second.token)).status).toBe(200);
		expect((await call(app, 'GET', '/auth/me', undefined, first.token)).status).toBe(401);
		expect((await call(app, 'GET', '/auth/me', undefined, third.token)).status).toBe(401);
		expect((await call(app, 'GET', '/auth/sessions')).status).toBe(401);
	});

	it('gives the cookie a new life when the session is renewed', async () => {
		const { app } = build({ session: cookieSession({ days: 7 }), sessions: { days: 7, renew: true } });
		const setup = await call(app, 'POST', '/auth/setup', ana);
		const cookie = (setup.headers.get('set-cookie') ?? '').split(';')[0];
		// used again within the minute: nothing is written and no cookie is sent
		expect((await call(app, 'GET', '/auth/me', undefined, undefined, { cookie })).headers.get('set-cookie')).toBeNull();
		db.prepare('UPDATE sessions SET last_used_at = ?').run(new Date(Date.now() - 3_600_000).toISOString());
		const later = await call(app, 'GET', '/auth/me', undefined, undefined, { cookie });
		expect(later.status).toBe(200);
		expect(later.headers.get('set-cookie')).toContain(`${cookie}; Max-Age=604800`);
		// a client that sends the token in a header is not handed a cookie
		db.prepare('UPDATE sessions SET last_used_at = ?').run(new Date(Date.now() - 3_600_000).toISOString());
		expect((await call(app, 'GET', '/auth/me', undefined, cookie.split('=')[1])).headers.get('set-cookie')).toBeNull();
	});

	it('does not end a session of someone else', async () => {
		const { app, auth } = build();
		const admin = await setUp(app);
		const made = (await auth.createAccount(ben.email, '', { via: 'signup' }))!;
		const theirs = (await auth.impersonate({ req: { header: () => undefined } } as any, admin.user, made.account.id))!;
		const id = (await auth.sessions(made.account.id))[0].id;
		expect((await call(app, 'DELETE', `/auth/sessions/${id}`, undefined, admin.token)).status).toBe(404);
		expect((await auth.userForToken(theirs.token))?.email).toBe(ben.email);
		expect(await auth.revokeSession(id)).toBe(true);
		expect(await auth.userForToken(theirs.token)).toBeUndefined();
	});

	it('lasts as many days as asked, and starts again on use only when renewing', async () => {
		const fixed = build({ sessions: { days: 7 } });
		const { token } = await setUp(fixed.app);
		const left = () => (Date.parse((db.prepare('SELECT expires_at FROM sessions').get() as { expires_at: string }).expires_at) - Date.now()) / 86_400_000;
		expect(left()).toBeGreaterThan(6.9);
		expect(left()).toBeLessThan(7.1);

		// half used up, and last used a while ago
		const half = new Date(Date.now() + 3 * 86_400_000).toISOString();
		const earlier = new Date(Date.now() - 3_600_000).toISOString();
		db.prepare('UPDATE sessions SET expires_at = ?, last_used_at = ?').run(half, earlier);
		expect(await fixed.auth.userForToken(token)).toBeDefined();
		expect(left()).toBeLessThan(3.1);
		expect((db.prepare('SELECT last_used_at FROM sessions').get() as { last_used_at: string }).last_used_at).not.toBe(earlier);

		const renewing = build({ sessions: { days: 7, renew: true } });
		db.prepare('UPDATE sessions SET expires_at = ?, last_used_at = ?').run(half, earlier);
		expect(await renewing.auth.userForToken(token)).toBeDefined();
		expect(left()).toBeGreaterThan(6.9);
	});
});

describe('the authenticator secret', () => {
	const turnOn = async (app: Hono, token: string) => {
		const setup = await json<{ secret: string }>(call(app, 'POST', '/auth/two-factor/setup', undefined, token));
		const stored = (db.prepare('SELECT totp_secret FROM users').get() as { totp_secret: string }).totp_secret;
		return { setup, stored };
	};

	it('is stored encrypted with a key, and codes still work', async () => {
		const { app } = build({ encryptionKey: key });
		const { token } = await setUp(app);
		const { stored } = await turnOn(app, token);
		expect(stored.startsWith('enc:')).toBe(true);
		const secret = secretBox(key, 'brace-auth/totp/users').open(stored)!;
		expect(secret).toHaveLength(20);
		// the setup can be read back while it is not yet on
		expect((await json(call(app, 'GET', '/auth/two-factor', undefined, token))).setup.secret).toBeTruthy();
		const code = totp(secret, Math.floor(Date.now() / 30_000));
		expect((await call(app, 'POST', '/auth/two-factor/enable', { code, password: ana.password }, token)).status).toBe(200);
	});

	it('encrypts the secrets that were stored plain, and cannot be read with another key', async () => {
		const plain = build();
		const { token } = await setUp(plain.app);
		const { stored } = await turnOn(plain.app, token);
		expect(stored.startsWith('enc:')).toBe(false);

		await build({ encryptionKey: key }).auth.ready;
		const after = (db.prepare('SELECT totp_secret FROM users').get() as { totp_secret: string }).totp_secret;
		expect(after.startsWith('enc:')).toBe(true);
		expect(secretBox(key, 'brace-auth/totp/users').open(after)!.toString('base64')).toBe(stored);

		// another key, or none, is said at the start, not by refusing every code later
		await expect(build({ encryptionKey: 'another secret of 32 characters....' }).auth.ready).rejects.toThrow(/another key/);
		const without = build();
		await expect(without.auth.ready).rejects.toThrow(/none was given/);
		expect((await call(without.app, 'GET', '/auth/status')).status).toBe(500);
		void token;
		expect(() => build({ encryptionKey: 'short' })).toThrow(/32/);
	});
});

describe('the password check', () => {
	it('refuses a password wherever one is set, in the shape of a failed schema', async () => {
		const { app } = build({ checkPassword: (password, { email }) => (password.includes(email.split('@')[0]) ? 'Not your own name' : null) });
		const refused = await call(app, 'POST', '/auth/setup', { email: ana.email, password: 'ana is great' });
		expect(refused.status).toBe(400);
		expect(await refused.json()).toEqual({ error: 'invalid', issues: { password: ['Not your own name'] } });
		const { token } = await setUp(app);
		expect((await call(app, 'POST', '/auth/password', { password: ana.password, newPassword: 'ana again 1' }, token)).status).toBe(400);
		await call(app, 'POST', '/auth/password-reset', { email: ana.email });
		expect((await call(app, 'POST', '/auth/password-reset/confirm', { token: tokenIn(sent[0].text), password: 'ana once more' })).status).toBe(400);
		// the link is still good after a refused password
		const { auth } = build();
		const { key: apiKey } = await auth.apiKeys.issue((await auth.accountByEmail(ana.email))!.id, 'old');
		expect((await call(app, 'POST', '/auth/password-reset/confirm', { token: tokenIn(sent[0].text), password: 'something else' })).status).toBe(200);
		// a reset is a recovery: a key made by whoever had the account does not outlive it
		expect(await auth.userForApiKey(apiKey)).toBeUndefined();
	});

	it('asks Have I Been Pwned with the first five characters of the hash only, and allows when it cannot', async () => {
		// SHA-1 of "password" is 5BAA61E4C9B93F3F0682250B6CF8331B7EE68FD8
		const asked: string[] = [];
		const found = breachedPassword({
			fetch: (async (url: string) => {
				asked.push(url);
				return new Response('0018A45C4D1DEF81644B54AB7F969B88D65:1\r\n1E4C9B93F3F0682250B6CF8331B7EE68FD8:3861493\r\n1E4C9B93F3F0682250B6CF8331B7EE68FD9:0');
			}) as typeof fetch,
		});
		expect(await found('password', { email: '' })).toMatch(/breach/);
		expect(asked).toEqual(['https://api.pwnedpasswords.com/range/5BAA6']);
		expect(await found('correct horse', { email: '' })).toBeNull();
		const down = breachedPassword({ fetch: (async () => Promise.reject(new Error('offline'))) as typeof fetch });
		expect(await down('password', { email: '' })).toBeNull();
		const padded = breachedPassword({ fetch: (async () => new Response('1E4C9B93F3F0682250B6CF8331B7EE68FD8:0')) as typeof fetch });
		expect(await padded('password', { email: '' })).toBeNull();
	});
});

describe('the account page', () => {
	it('changes the password with the old one, and ends the other sessions', async () => {
		const { app } = build();
		const first = await setUp(app);
		const second = await json<{ token: string }>(call(app, 'POST', '/auth/login', ana));
		expect((await call(app, 'POST', '/auth/password', { password: 'wrong wrong', newPassword: 'a new password' }, second.token)).status).toBe(401);
		expect((await call(app, 'POST', '/auth/password', { password: ana.password, newPassword: 'short' }, second.token)).status).toBe(400);
		expect((await call(app, 'POST', '/auth/password', { password: ana.password, newPassword: 'a new password' })).status).toBe(401);
		expect((await call(app, 'POST', '/auth/password', { password: ana.password, newPassword: 'a new password' }, second.token)).status).toBe(204);
		expect((await call(app, 'GET', '/auth/me', undefined, second.token)).status).toBe(200);
		expect((await call(app, 'GET', '/auth/me', undefined, first.token)).status).toBe(401);
		expect((await call(app, 'POST', '/auth/login', ana)).status).toBe(401);
		expect((await call(app, 'POST', '/auth/login', { email: ana.email, password: 'a new password' })).status).toBe(200);
		expect(events.map((e) => e.action)).toContain('auth.password_change');
	});

	it('changes the email only when the link sent to the new address is opened', async () => {
		const { app, auth } = build();
		const { token, user } = await setUp(app);
		expect((await call(app, 'POST', '/auth/email', { email: 'new@example.com', password: 'wrong wrong' }, token)).status).toBe(401);
		expect((await call(app, 'POST', '/auth/email', { email: 'not an email', password: ana.password }, token)).status).toBe(400);
		expect((await call(app, 'POST', '/auth/email', { email: 'New@Example.com', password: ana.password }, token)).status).toBe(202);
		expect(sent).toHaveLength(1);
		expect(sent[0].to).toBe('new@example.com');
		expect(sent[0].text).toContain('https://app.test/email?token=');
		expect((await auth.accountById(user.id))?.email).toBe(ana.email);

		// a link of another kind is not taken
		await call(app, 'POST', '/auth/password-reset', { email: ana.email });
		expect((await call(app, 'POST', '/auth/email/confirm', { token: tokenIn(sent[1].text) })).status).toBe(404);

		const confirmed = await call(app, 'POST', '/auth/email/confirm', { token: tokenIn(sent[0].text) });
		expect(confirmed.status).toBe(200);
		expect((await confirmed.json()) as any).toMatchObject({ ok: true, user: { email: 'new@example.com' } });
		expect((await call(app, 'POST', '/auth/email/confirm', { token: tokenIn(sent[0].text) })).status).toBe(404);
		// the old address is told, and the reset link that went to it is dead
		expect(sent.at(-1)).toMatchObject({ to: ana.email, subject: 'Your email address was changed' });
		expect((await call(app, 'POST', '/auth/password-reset/confirm', { token: tokenIn(sent[1].text), password: 'a new password' })).status).toBe(404);
		expect((await call(app, 'POST', '/auth/login', { email: 'new@example.com', password: ana.password })).status).toBe(200);
		expect((await call(app, 'GET', '/auth/me', undefined, token)).status).toBe(200);
	});

	it('sends nothing for an address that is taken, and refuses it at the link too', async () => {
		const { app, auth } = build();
		const { token } = await setUp(app);
		expect((await call(app, 'POST', '/auth/email', { email: ben.email, password: ana.password }, token)).status).toBe(202);
		await auth.createAccount(ben.email, '', { via: 'signup' });
		// taken between the request and the link
		expect((await call(app, 'POST', '/auth/email/confirm', { token: tokenIn(sent[0].text) })).status).toBe(409);
		const before = sent.length;
		expect((await call(app, 'POST', '/auth/email', { email: ben.email, password: ana.password }, token)).status).toBe(202);
		expect(sent).toHaveLength(before);
	});

	it('deletes the account only when the app allows it, with the password', async () => {
		const none = build();
		const { token, user } = await setUp(none.app);
		expect((await call(none.app, 'POST', '/auth/account/delete', { password: ana.password }, token)).status).toBe(404);

		let allowed = false;
		const { app, auth } = build({ mayDeleteAccount: () => allowed });
		expect((await call(app, 'POST', '/auth/account/delete', { password: 'wrong wrong' }, token)).status).toBe(401);
		expect((await call(app, 'POST', '/auth/account/delete', { password: ana.password }, token)).status).toBe(403);
		allowed = true;
		await auth.apiKeys.issue(user.id, 'ci');
		expect((await call(app, 'POST', '/auth/account/delete', { password: ana.password }, token)).status).toBe(204);
		expect(await auth.accountById(user.id)).toBeUndefined();
		expect((await call(app, 'GET', '/auth/me', undefined, token)).status).toBe(401);
		for (const table of ['sessions', 'auth_api_keys', 'users']) expect((db.prepare(`SELECT count(*) AS n FROM ${table}`).get() as { n: number }).n).toBe(0);
		expect(await auth.removeAccount(user.id)).toBe(false);
	});
});

describe('signing up', () => {
	it('is off unless asked for', async () => {
		const { app } = build();
		expect((await call(app, 'POST', '/auth/signup', ben)).status).toBe(404);
		expect(await json(call(app, 'GET', '/auth/status'))).not.toHaveProperty('signUp');
	});

	it('makes the account only when the emailed link is opened', async () => {
		const { app, auth } = build({ signUp: true });
		// not before the owner has made the first account
		expect((await call(app, 'POST', '/auth/signup', ben)).status).toBe(409);
		await setUp(app);
		expect((await json(call(app, 'GET', '/auth/status'))).signUp).toBe(true);
		expect((await call(app, 'POST', '/auth/signup', { email: ben.email, password: 'short' })).status).toBe(400);
		const asked = await call(app, 'POST', '/auth/signup', ben);
		expect(asked.status).toBe(202);
		expect(await auth.accountByEmail(ben.email)).toBeUndefined();
		expect(sent[0]).toMatchObject({ to: ben.email, subject: 'Confirm your email address' });
		expect(sent[0].text).toContain('https://app.test/verify?token=');
		expect((await call(app, 'POST', '/auth/login', ben)).status).toBe(401);

		// the link alone makes nothing: the password is asked again
		expect((await call(app, 'POST', '/auth/signup/confirm', { token: tokenIn(sent[0].text) })).status).toBe(401);
		expect((await call(app, 'POST', '/auth/signup/confirm', { token: tokenIn(sent[0].text), password: 'not the one' })).status).toBe(401);
		expect(await auth.accountByEmail(ben.email)).toBeUndefined();
		const made = await call(app, 'POST', '/auth/signup/confirm', { token: tokenIn(sent[0].text), password: ben.password });
		expect(made.status).toBe(201);
		const body = (await made.json()) as { token: string; user: User };
		expect(body.user).toMatchObject({ email: ben.email, role: 'member' });
		expect((await call(app, 'GET', '/auth/me', undefined, body.token)).status).toBe(200);
		expect((await call(app, 'POST', '/auth/signup/confirm', { token: tokenIn(sent[0].text), password: ben.password })).status).toBe(404);
		expect((await call(app, 'POST', '/auth/login', ben)).status).toBe(200);
		expect(events.map((e) => e.action)).toContain('user.signup');
	});

	it('answers the same for an address that has an account, and sends it nothing', async () => {
		const { app } = build({ signUp: true });
		await setUp(app);
		const again = await call(app, 'POST', '/auth/signup', { email: ana.email, password: 'another password' });
		expect(again.status).toBe(202);
		expect(sent).toHaveLength(0);
		expect((await call(app, 'POST', '/auth/login', ana)).status).toBe(200);
	});

	it('takes a filled honeypot for a bot, and is limited per email', async () => {
		const { app, auth } = build({ signUp: { honeypot: 'nickname' } });
		await setUp(app);
		expect((await call(app, 'POST', '/auth/signup', { ...ben, nickname: 'buy now' })).status).toBe(202);
		expect(sent).toHaveLength(0);
		expect(await auth.accountByEmail(ben.email)).toBeUndefined();
		for (let i = 0; i < 4; i++) expect((await call(app, 'POST', '/auth/signup', ben)).status).toBe(202);
		expect((await call(app, 'POST', '/auth/signup', ben)).status).toBe(429);
	});

	it('does not take the link of another kind, nor a sign-up link as a new email', async () => {
		const { app } = build({ signUp: true });
		const { token } = await setUp(app);
		await call(app, 'POST', '/auth/email', { email: 'new@example.com', password: ana.password }, token);
		expect((await call(app, 'POST', '/auth/signup/confirm', { token: tokenIn(sent[0].text) })).status).toBe(404);
		await call(app, 'POST', '/auth/signup', ben);
		expect((await call(app, 'POST', '/auth/email/confirm', { token: tokenIn(sent[1].text) })).status).toBe(404);
		// neither was used up by the wrong route
		expect((await call(app, 'POST', '/auth/email/confirm', { token: tokenIn(sent[0].text) })).status).toBe(200);
		expect((await call(app, 'POST', '/auth/signup/confirm', { token: tokenIn(sent[1].text), password: ben.password })).status).toBe(201);
	});

	it('keeps a later sign-up for the same address from putting its password in place of the first', async () => {
		const { app } = build({ signUp: true });
		await setUp(app);
		await call(app, 'POST', '/auth/signup', ben);
		// someone else asks for the same address with a password of their own
		await call(app, 'POST', '/auth/signup', { email: ben.email, password: 'the attacker knows' });
		expect(sent).toHaveLength(2);
		// their link, opened by the owner of the mailbox, makes nothing without their password
		expect((await call(app, 'POST', '/auth/signup/confirm', { token: tokenIn(sent[1].text), password: ben.password })).status).toBe(401);
		// the first link still works, with the password it was asked with
		expect((await call(app, 'POST', '/auth/signup/confirm', { token: tokenIn(sent[0].text), password: ben.password })).status).toBe(201);
		expect((await call(app, 'POST', '/auth/login', { email: ben.email, password: 'the attacker knows' })).status).toBe(401);
		expect((await call(app, 'POST', '/auth/signup/confirm', { token: tokenIn(sent[1].text), password: 'the attacker knows' })).status).toBe(409);
	});

	it('makes the account at once without verification, and lets the app refuse', async () => {
		const { app } = build({ signUp: true }, { mail: false });
		await setUp(app);
		const made = await call(app, 'POST', '/auth/signup', ben);
		expect(made.status).toBe(201);
		expect(((await made.json()) as { token: string }).token).toBeTruthy();
		expect((await call(app, 'POST', '/auth/signup', ben)).status).toBe(409);
		expect((await call(app, 'POST', '/auth/signup', { email: 'bot@example.com', password: 'a password', website: 'x' })).status).toBe(403);

		const closed = build({ signUp: { verify: false }, newAccount: (how) => (how.via === 'signup' ? null : { role: 'admin' }) });
		expect((await call(closed.app, 'POST', '/auth/signup', { email: 'cy@example.com', password: 'a password' })).status).toBe(403);

		// off unless asked for, even with links
		const invited = build({ changeEmail: false });
		expect((await call(invited.app, 'POST', '/auth/email', { email: 'x@example.com', password: ana.password })).status).toBe(404);
		expect(() => build({ signUp: { verify: true } }, { mail: false })).toThrow(/links/);
	});
});

describe('sign-in codes by email', () => {
	const codeIn = (text: string) => /\b(\d{6})\b/.exec(text)![1];

	it('signs in with the code, once', async () => {
		const { app } = build();
		await setUp(app);
		expect((await json(call(app, 'GET', '/auth/status'))).emailCodes).toBe(true);
		expect((await call(app, 'POST', '/auth/email-code', { email: ana.email })).status).toBe(202);
		expect((await call(app, 'POST', '/auth/email-code', { email: 'nobody@example.com' })).status).toBe(202);
		expect(sent).toHaveLength(1);
		const code = codeIn(sent[0].text);
		const wrong = code === '000000' ? '000001' : '000000';
		expect((await call(app, 'POST', '/auth/email-code/confirm', { email: ana.email, code: wrong })).status).toBe(401);
		const ok = await call(app, 'POST', '/auth/email-code/confirm', { email: ' Ana@Example.com ', code: `${code.slice(0, 3)} ${code.slice(3)}` });
		expect(ok.status).toBe(200);
		expect(((await ok.json()) as { user: User }).user.email).toBe(ana.email);
		expect((await call(app, 'POST', '/auth/email-code/confirm', { email: ana.email, code })).status).toBe(401);
	});

	it('locks the email after five wrong codes, and is no way around the lock through the magic link', async () => {
		const { app } = build();
		await setUp(app);
		await call(app, 'POST', '/auth/email-code', { email: ana.email });
		const code = codeIn(sent[0].text);
		// the code as the token of a magic link is not a token
		expect((await call(app, 'POST', '/auth/magic-link/confirm', { token: `code\n${ana.email}\n${code}` })).status).toBe(404);
		const wrong = code === '000000' ? '000001' : '000000';
		for (let i = 0; i < 5; i++) expect((await call(app, 'POST', '/auth/email-code/confirm', { email: ana.email, code: wrong })).status).toBe(401);
		expect((await call(app, 'POST', '/auth/email-code/confirm', { email: ana.email, code })).status).toBe(429);
	});

	it('is off without codes', async () => {
		const { app } = build({ links: { tokens: createTokens(db), magic: true, url: () => '', send: () => {} } });
		expect((await call(app, 'POST', '/auth/email-code', { email: ana.email })).status).toBe(404);
	});
});

describe('API keys', () => {
	it('makes a key with the password, shows it once, and finds its user', async () => {
		const off = build();
		const { token, user } = await setUp(off.app);
		expect((await call(off.app, 'GET', '/auth/api-keys', undefined, token)).status).toBe(404);

		const { app, auth } = build({ apiKeys: true });
		expect((await call(app, 'POST', '/auth/api-keys', { name: 'ci', password: 'wrong wrong' }, token)).status).toBe(401);
		expect((await call(app, 'POST', '/auth/api-keys', { name: '  ', password: ana.password }, token)).status).toBe(400);
		const made = await call(app, 'POST', '/auth/api-keys', { name: 'ci', password: ana.password, days: 30 }, token);
		expect(made.status).toBe(201);
		const body = (await made.json()) as { id: string; key: string; hint: string; expiresAt: string };
		expect(body.key).toMatch(/^bk_[A-Za-z0-9_-]{43}$/);
		expect(body.hint).toBe(body.key.slice(0, 7));
		expect(JSON.stringify(db.prepare('SELECT * FROM auth_api_keys').all())).not.toContain(body.key);

		const list = await json<any[]>(call(app, 'GET', '/auth/api-keys', undefined, token));
		expect(list).toEqual([expect.objectContaining({ id: body.id, name: 'ci', hint: body.hint })]);
		expect(list[0]).not.toHaveProperty('key');

		expect(await auth.userForApiKey(body.key)).toMatchObject({ user: { id: user.id }, key: { name: 'ci' } });
		expect((await auth.apiKeys.list(user.id))[0].lastUsedAt).toBeTruthy();
		expect(await auth.userForApiKey('bk_nope')).toBeUndefined();
		expect(await auth.userForApiKey(undefined)).toBeUndefined();
		// a key is not a session
		expect((await call(app, 'GET', '/auth/me', undefined, body.key)).status).toBe(401);

		expect((await call(app, 'DELETE', `/auth/api-keys/${body.id}`, undefined, token)).status).toBe(204);
		expect((await call(app, 'DELETE', `/auth/api-keys/${body.id}`, undefined, token)).status).toBe(404);
		expect(await auth.userForApiKey(body.key)).toBeUndefined();
	});

	it('stops working when it expires or its user is banned, and carries the app\'s data', async () => {
		const { app, auth } = build();
		const { user } = await setUp(app);
		const { key, record } = await auth.apiKeys.issue(user.id, 'reports', { days: 1, data: { scopes: ['read'] } });
		expect((await auth.userForApiKey(key))?.key.data).toEqual({ scopes: ['read'] });
		await auth.ban(user.id);
		expect(await auth.userForApiKey(key)).toBeUndefined();
		await auth.unban(user.id);
		expect(await auth.userForApiKey(key)).toBeDefined();
		db.prepare('UPDATE auth_api_keys SET expires_at = ? WHERE id = ?').run(new Date(Date.now() - 1000).toISOString(), record.id);
		expect(await auth.userForApiKey(key)).toBeUndefined();
	});
});

describe('what an admin does', () => {
	it('bans an account: its sessions end and it cannot sign in until it is unbanned', async () => {
		const { app, auth } = build({ signUp: true }, { mail: false });
		await setUp(app);
		const member = await json<{ token: string; user: User }>(call(app, 'POST', '/auth/signup', ben));
		expect(await auth.banned(member.user.id)).toBeNull();
		expect(await auth.ban(member.user.id, 'spam')).toBe(true);
		expect(await auth.ban('nobody')).toBe(false);
		expect(await auth.banned(member.user.id)).toMatchObject({ reason: 'spam' });
		expect((await call(app, 'GET', '/auth/me', undefined, member.token)).status).toBe(401);
		const refused = await call(app, 'POST', '/auth/login', ben);
		expect(refused.status).toBe(403);
		expect(await refused.json()).toEqual({ error: 'banned' });
		// a wrong password still says nothing about the ban
		expect((await call(app, 'POST', '/auth/login', { ...ben, password: 'wrong wrong' })).status).toBe(401);
		expect((await auth.signIn({ json: (body: unknown, status = 200) => Response.json(body, { status }), req: { header: () => undefined } } as any, member.user, 'test')).status).toBe(403);
		expect(await auth.unban(member.user.id)).toBe(true);
		expect((await call(app, 'POST', '/auth/login', ben)).status).toBe(200);
	});

	it('signs in as a user for a short while, marked, and unable to confirm anything', async () => {
		const { app, auth } = build({ signUp: true, sessions: { renew: true }, apiKeys: true, mayDeleteAccount: () => true }, { mail: false });
		const admin = await setUp(app);
		const member = await json<{ token: string; user: User }>(call(app, 'POST', '/auth/signup', ben));
		const fake = { req: { header: () => undefined } } as any;
		const as = (await auth.impersonate(fake, admin.user, member.user.id, { minutes: 5 }))!;
		expect(await auth.impersonate(fake, admin.user, 'nobody')).toBeNull();
		expect(Date.parse(as.expiresAt) - Date.now()).toBeLessThan(5 * 60_000 + 1000);
		const me = await json(call(app, 'GET', '/auth/me', undefined, as.token));
		expect(me).toMatchObject({ user: { email: ben.email }, impersonatedBy: admin.user.id });
		expect(await json(call(app, 'GET', '/auth/me', undefined, member.token))).not.toHaveProperty('impersonatedBy');
		expect(events.at(-1)).toMatchObject({ action: 'auth.impersonate', actor: ana.email, subjectId: member.user.id });

		// even with the password, which an admin could have set
		for (const [path, body] of [
			['/auth/password', { password: ben.password, newPassword: 'taken over 1' }],
			['/auth/api-keys', { name: 'mine', password: ben.password }],
			['/auth/account/delete', { password: ben.password }],
		] as const) {
			const refused = await call(app, 'POST', path, body, as.token);
			expect(refused.status).toBe(403);
			expect(await refused.json()).toEqual({ error: 'impersonating' });
		}

		// nor end the user's sessions, take their keys or start their two-factor setup
		const theirKey = (await auth.apiKeys.issue(member.user.id, 'theirs')).record;
		const theirSession = (await auth.sessions(member.user.id)).find((s) => !s.impersonatedBy)!;
		for (const [method, path] of [
			['DELETE', '/auth/sessions'],
			['DELETE', `/auth/sessions/${theirSession.id}`],
			['DELETE', `/auth/api-keys/${theirKey.id}`],
			['POST', '/auth/two-factor/setup'],
		] as const) {
			const refused = await call(app, method, path, undefined, as.token);
			expect(await refused.json()).toEqual({ error: 'impersonating' });
		}
		expect((await call(app, 'GET', '/auth/me', undefined, member.token)).status).toBe(200);

		// using it does not make it last longer
		db.prepare('UPDATE sessions SET last_used_at = ? WHERE impersonated_by IS NOT NULL').run(new Date(Date.now() - 3_600_000).toISOString());
		expect(await auth.userForToken(as.token)).toBeDefined();
		expect((await auth.sessionOf({ req: { header: (name: string) => (name === 'authorization' ? `Bearer ${as.token}` : undefined) } } as any))?.expiresAt).toBe(
			(db.prepare('SELECT expires_at FROM sessions WHERE impersonated_by IS NOT NULL').get() as { expires_at: string }).expires_at,
		);
		expect(Date.parse((await auth.sessions(member.user.id)).find((s) => s.impersonatedBy)!.expiresAt) - Date.now()).toBeLessThan(5 * 60_000 + 1000);
		// it may end itself
		const own = (await auth.sessions(member.user.id)).find((s) => s.impersonatedBy)!;
		expect((await call(app, 'DELETE', `/auth/sessions/${own.id}`, undefined, as.token)).status).toBe(204);

		// an admin who is banned or removed loses the sessions they began as others
		const second = (await auth.impersonate(fake, admin.user, member.user.id))!;
		await auth.ban(admin.user.id);
		expect(await auth.userForToken(second.token)).toBeUndefined();
		await auth.unban(admin.user.id);
		const third = (await auth.impersonate(fake, admin.user, member.user.id))!;
		await auth.removeAccount(admin.user.id);
		expect(await auth.userForToken(third.token)).toBeUndefined();
		expect(await auth.userForToken(member.token)).toBeDefined();

		await auth.ban(member.user.id);
		expect(await auth.impersonate(fake, admin.user, member.user.id)).toBeNull();
	});

	it('does not let an admin signed in as a user link a provider to the account', async () => {
		const { auth } = build({ signUp: true }, { mail: false });
		const oauth = createOAuth<User>(db, {
			auth,
			providers: { google: { type: 'google', clientId: 'id', clientSecret: 'secret' } },
			urls: { page: () => 'https://app.test/cb', api: () => 'https://app.test/api/cb' },
			client: { authorizationUrl: async () => 'https://provider.test/authorize', complete: async () => ({ subject: 's', email: null, emailVerified: false }) },
		});
		const app = new Hono();
		app.route('/auth', auth.routes);
		app.route('/auth', oauth.routes);
		const admin = await setUp(app);
		const member = await json<{ token: string; user: User }>(call(app, 'POST', '/auth/signup', ben));
		const as = (await auth.impersonate({ req: { header: () => undefined } } as any, admin.user, member.user.id))!;
		const refused = await call(app, 'POST', '/auth/oauth/google/start', { link: true }, as.token);
		expect(refused.status).toBe(403);
		expect(await refused.json()).toEqual({ error: 'impersonating' });
		expect((await call(app, 'POST', '/auth/oauth/google/start', { link: true }, member.token)).status).toBe(200);
	});

	it('does not sign a banned account in through a reset invite', async () => {
		const { app, auth } = build();
		const { user } = await setUp(app);
		await auth.ban(user.id);
		const { token } = await createInvites(db).issue(ana.email, {}, { userId: user.id });
		const refused = await call(app, 'POST', `/auth/invite/${token}`, { password: 'a new password' });
		expect(refused.status).toBe(403);
		expect(await refused.json()).toEqual({ error: 'banned' });
		expect(await auth.sessions(user.id)).toHaveLength(0);
	});

	it('removes an account inside a transaction of the app', async () => {
		const { app, auth } = build();
		const { user } = await setUp(app);
		db.exec('BEGIN');
		expect(await auth.removeAccount(user.id)).toBe(true);
		db.exec('ROLLBACK');
		expect(await auth.accountById(user.id)).toBeDefined();
		db.exec('BEGIN');
		await auth.removeAccount(user.id);
		db.exec('COMMIT');
		expect(await auth.accountById(user.id)).toBeUndefined();
	});
});
