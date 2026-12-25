import { DatabaseSync } from 'node:sqlite';
import { Hono } from 'hono';
import { beforeEach, describe, expect, it } from 'vitest';
import { AuthError, createClient, needsCode } from '../src/client.ts';
import { createTables, createTokens, openApi, totp, type OAuthClient, type WebAuthn } from '../src/index.ts';
import { cookieSession, createAuth, createOAuth, createPasskeys } from '../src/hono.ts';

type User = { id: string; email: string };

let db: DatabaseSync;
let sent: string[];
const ana = { email: 'ana@example.com', password: 'correct horse' };

/** An app with everything on, and its routes as `fetch`. */
function build({ cookies = false }: { cookies?: boolean } = {}) {
	const auth = createAuth<User>(db, {
		issuer: 'Test App',
		me: () => ({}),
		newAccount: () => ({}),
		links: { tokens: createTokens(db), magic: true, codes: true, url: (kind, token) => `https://app.test/${kind}?token=${token}`, send: (_to, _subject, text) => sent.push(text) },
		signUp: true,
		changeEmail: true,
		apiKeys: true,
		mayDeleteAccount: () => true,
		session: cookies ? cookieSession() : undefined,
	});
	const passkeys = createPasskeys(db, {
		settings: { rpId: 'app.test', rpName: 'Test', origins: ['https://app.test'] },
		realm: { accounts: 'users', sessions: 'sessions', passkeys: 'passkeys', idColumn: 'user_id', subject: 'user', event: { prefix: 'auth', realm: 'users' } },
		webauthn: {} as WebAuthn,
		personById: auth.accountById,
		sessionUser: auth.userForToken,
		startSession: async (c, user, via) => await auth.signIn(c, user as User, via, true),
		ticketUser: auth.ticketUser,
		finishTicket: async (c, ticket, user, via) => await auth.finishTicket(c, ticket, user as User, via),
		confirm: (c, user, password) => auth.confirm(c, user as User, password),
		session: auth.session,
	});
	const oauth = createOAuth<User>(db, { auth, providers: {}, client: {} as OAuthClient });
	const app = new Hono();
	app.route('/auth', auth.routes);
	app.route('/auth', passkeys.routes);
	app.route('/auth', oauth.routes);
	let cookie = '';
	const fetchApp = (async (url: string, init: RequestInit) => {
		const answer = await app.request(url, { ...init, headers: { ...(init.headers as Record<string, string>), ...(cookie ? { cookie } : {}) } });
		const set = answer.headers.get('set-cookie');
		if (set) cookie = set.split(';')[0];
		return answer;
	}) as typeof fetch;
	return { app, auth, client: createClient<User>({ baseUrl: '/auth/', fetch: fetchApp }) };
}

const tokenIn = (text: string) => /token=([A-Za-z0-9_-]{43})/.exec(text)![1];

beforeEach(async () => {
	db = new DatabaseSync(':memory:');
	db.exec('PRAGMA foreign_keys = ON');
	await createTables(db);
	sent = [];
});

describe('the client', () => {
	it('signs in, keeps the token, and calls the account routes with it', async () => {
		const { client } = build();
		expect((await client.status()).setupRequired).toBe(true);
		const setup = await client.setup(ana.email, ana.password);
		expect(setup.user.email).toBe(ana.email);
		expect(client.token.get()).toBe(setup.token);
		expect((await client.me()).user.email).toBe(ana.email);

		const sessions = await client.sessions.list();
		expect(sessions).toEqual([expect.objectContaining({ current: true })]);
		const made = await client.apiKeys.create('ci', { password: ana.password });
		expect(made.key).toMatch(/^bk_/);
		expect(await client.apiKeys.list()).toHaveLength(1);
		await client.apiKeys.revoke(made.id);

		await client.account.changePassword('a new password', ana.password);
		await client.account.changeEmail('new@example.com', 'a new password');
		expect((await client.account.confirmEmail(tokenIn(sent[0]))).user.email).toBe('new@example.com');

		await client.logout();
		expect(client.token.get()).toBeNull();
		await expect(client.me()).rejects.toMatchObject({ status: 401, code: 'unauthorized' });
	});

	it('gives the second step as a result, and failures as errors with their code', async () => {
		const { client } = build();
		await client.setup(ana.email, ana.password);
		const { secret } = await client.twoFactor.setup();
		const key = (db.prepare('SELECT totp_secret FROM users').get() as { totp_secret: string }).totp_secret;
		expect(secret).toBeTruthy();
		const step = Math.floor(Date.now() / 30_000);
		const { backupCodes } = await client.twoFactor.enable(totp(Buffer.from(key, 'base64'), step), ana.password);
		expect(backupCodes).toHaveLength(10);
		expect((await client.twoFactor.state()).enabled).toBe(true);

		const first = await client.login(ana.email, ana.password);
		expect(needsCode(first)).toBe(true);
		if (!needsCode(first)) throw new Error('expected the code step');
		const done = await client.loginCode(first.ticket, backupCodes[0]);
		expect(client.token.get()).toBe(done.token);

		const wrong = await client.login(ana.email, 'wrong wrong').catch((e) => e);
		expect(wrong).toBeInstanceOf(AuthError);
		expect(wrong).toMatchObject({ status: 401, code: 'invalid_credentials' });
		const short = (await client.account.changePassword('short', ana.password).catch((e) => e)) as AuthError;
		expect(short.code).toBe('invalid');
		expect(short.issues?.newPassword).toBeTruthy();
		for (let i = 0; i < 5; i++) await client.login(ana.email, 'wrong wrong').catch(() => {});
		const locked = (await client.login(ana.email, ana.password).catch((e) => e)) as AuthError;
		expect(locked.status).toBe(429);
		expect(locked.retryAfter).toBeGreaterThan(0);
	});

	it('signs up, signs in by link and by code, and deletes the account', async () => {
		const { client, auth } = build();
		await auth.createAccount('owner@example.com', '', { via: 'setup' });
		expect(await client.signUp.request(ana.email, ana.password)).toEqual({ ok: true });
		const made = await client.signUp.confirm(tokenIn(sent[0]), ana.password);
		expect(client.token.get()).toBe(made.token);
		await client.logout();

		await client.magicLink.request(ana.email);
		const byLink = await client.magicLink.confirm(tokenIn(sent[1]));
		expect(needsCode(byLink)).toBe(false);
		await client.emailCode.request(ana.email);
		const byCode = await client.emailCode.confirm(ana.email, /\b(\d{6})\b/.exec(sent[2])![1]);
		expect(needsCode(byCode)).toBe(false);
		await client.sessions.revokeOthers();
		expect(await client.sessions.list()).toHaveLength(1);

		await client.passwordReset.request(ana.email);
		expect(await client.passwordReset.confirm(tokenIn(sent[3]), 'another password')).toEqual({ ok: true });
		const again = await client.login(ana.email, 'another password');
		expect(needsCode(again)).toBe(false);
		await client.account.delete('another password');
		expect(client.token.get()).toBeNull();
		await expect(client.login(ana.email, 'another password')).rejects.toMatchObject({ code: 'invalid_credentials' });
	});

	it('works with cookie sessions, where no token is ever given', async () => {
		const { client } = build({ cookies: true });
		const setup = await client.setup(ana.email, ana.password);
		expect(setup.token).toBeUndefined();
		expect(client.token.get()).toBeNull();
		expect((await client.me()).user.email).toBe(ana.email);
		await client.logout();
		await expect(client.me()).rejects.toMatchObject({ status: 401 });
	});
});

describe('the OpenAPI fragment', () => {
	it('has every route of the routers and no other', () => {
		const { app } = build();
		const real = new Set(
			app.routes
				.filter((route) => route.method !== 'ALL')
				.map((route) => `${route.method.toLowerCase()} ${route.path.replace(/:(\w+)/g, '{$1}')}`),
		);
		const fragment = openApi({ links: { magic: true, codes: true }, signUp: true, changeEmail: true, deleteAccount: true, apiKeys: true, passkeys: true, providers: true });
		const described = new Set(Object.entries(fragment.paths).flatMap(([path, methods]) => Object.keys(methods).map((method) => `${method} ${path}`)));
		expect([...real].filter((route) => !described.has(route))).toEqual([]);
		expect([...described].filter((route) => !real.has(route))).toEqual([]);
	});

	it('lists only what is on, under the prefix, and points only at schemas it has', () => {
		const small = openApi({ prefix: '/api/auth', cookie: 'session' });
		expect(Object.keys(small.paths)).toContain('/api/auth/login');
		for (const off of ['/signup', '/api-keys', '/password-reset', '/email', '/passkeys', '/identities', '/account/delete']) expect(small.paths).not.toHaveProperty(`/api/auth${off}`);
		expect(small.components.securitySchemes.authSession).toEqual({ type: 'apiKey', in: 'cookie', name: 'session' });
		expect(openApi().components.securitySchemes.authSession).toEqual({ type: 'http', scheme: 'bearer' });
		expect(openApi({ links: true }).paths).not.toHaveProperty('/auth/magic-link');
		expect(openApi({ links: true }).paths).not.toHaveProperty('/auth/email');
		expect(Object.keys(openApi({ signUp: { verify: false } }).paths['/auth/signup'].post as { responses: object }['responses'])).toBeTruthy();

		const full = openApi({ links: { magic: true, codes: true }, signUp: true, changeEmail: true, deleteAccount: true, apiKeys: true, passkeys: true, providers: true });
		const text = JSON.stringify(full);
		const pointed = new Set([...text.matchAll(/#\/components\/schemas\/(\w+)/g)].map((m) => m[1]));
		expect([...pointed].filter((name) => !(name in full.components.schemas))).toEqual([]);
		const ids = Object.values(full.paths).flatMap((methods) => Object.values(methods).map((op) => (op as { operationId: string }).operationId));
		expect(new Set(ids).size).toBe(ids.length);
		expect((full.paths['/auth/sessions/{id}'].delete as { parameters: unknown[] }).parameters).toEqual([{ name: 'id', in: 'path', required: true, schema: { type: 'string' } }]);
	});
});
