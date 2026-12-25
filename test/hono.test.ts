import { DatabaseSync } from 'node:sqlite';
import { Hono } from 'hono';
import { beforeEach, describe, expect, it } from 'vitest';
import { createTables, createTokens, createInvites, totp, userRealm, type OAuthClient, type WebAuthn } from '../src/index.ts';
import { createAuth, createOAuth, createPasskeys, type AuthEvent } from '../src/hono.ts';

type User = { id: string; email: string; role: string };

let db: DatabaseSync;
let events: AuthEvent[];
let sent: { to: string; text: string }[];

const ana = { email: 'ana@example.com', password: 'correct horse' };

/** An app the way a host builds one: a `role` column of its own, chosen when an account is made. */
function build({
	refuseProviders = false,
	twoFactorRequired = false,
	addressOf,
}: { refuseProviders?: boolean; twoFactorRequired?: boolean; addressOf?: (c: import('hono').Context) => string | null } = {}) {
	db.exec("ALTER TABLE users ADD COLUMN role TEXT NOT NULL DEFAULT 'admin'");
	const auth = createAuth<User>(db, {
		issuer: 'Test App',
		columns: ['role'],
		me: (user) => ({ greeting: `hello ${user.role}` }),
		newAccount: (how) => (how.via === 'setup' ? { role: 'admin' } : how.via === 'invite' ? { role: String(how.data.role) } : refuseProviders ? null : { role: 'member' }),
		twoFactorRequired: () => twoFactorRequired,
		status: { theme: 'dark' },
		links: { tokens: createTokens(db), magic: true, url: (kind, token) => `https://app.test/${kind}?token=${token}`, send: (to, _subject, text) => sent.push({ to, text }) },
		addressOf,
		onEvent: (_c, e) => events.push(e),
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

beforeEach(async () => {
	db = new DatabaseSync(':memory:');
	db.exec('PRAGMA foreign_keys = ON');
	await createTables(db);
	events = [];
	sent = [];
});

describe('login', () => {
	it('sets up the first user, who logs in, is told who they are, and logs out', async () => {
		const { app } = build();
		expect(await (await call(app, 'GET', '/auth/status')).json()).toEqual({ setupRequired: true, passwordReset: true, magicLinks: true, theme: 'dark' });
		const setup = await call(app, 'POST', '/auth/setup', ana);
		expect(setup.status).toBe(201);
		expect(((await setup.json()) as { user: User }).user).toMatchObject({ email: ana.email, role: 'admin' });
		expect(((await (await call(app, 'GET', '/auth/status')).json()) as { setupRequired: boolean }).setupRequired).toBe(false);
		expect((await call(app, 'POST', '/auth/setup', ana)).status).toBe(409);

		const login = (await (await call(app, 'POST', '/auth/login', ana)).json()) as { token: string; user: User };
		expect(login.user).toEqual({ id: expect.any(String), email: ana.email, role: 'admin' });
		const me = (await (await call(app, 'GET', '/auth/me', undefined, login.token)).json()) as Record<string, unknown>;
		expect(me).toMatchObject({ greeting: 'hello admin', twoFactor: { enabled: false, required: false } });
		expect((await call(app, 'POST', '/auth/logout', undefined, login.token)).status).toBe(204);
		expect((await call(app, 'GET', '/auth/me', undefined, login.token)).status).toBe(401);
		expect(events.map((e) => e.action)).toEqual(['auth.setup', 'auth.login_failed', 'auth.login', 'auth.logout']);
	});

	it('refuses a wrong password the same way as an unknown email, and locks after five failures', async () => {
		const { app } = build();
		await call(app, 'POST', '/auth/setup', ana);
		const wrong = await call(app, 'POST', '/auth/login', { email: ana.email, password: 'nope nope' });
		const unknown = await call(app, 'POST', '/auth/login', { email: 'who@example.com', password: 'nope nope' });
		expect(wrong.status).toBe(401);
		expect(await wrong.json()).toEqual(await unknown.json());
		for (let i = 0; i < 4; i++) await call(app, 'POST', '/auth/login', { email: ana.email, password: 'nope nope' });
		const locked = await call(app, 'POST', '/auth/login', ana);
		expect(locked.status).toBe(429);
		expect(locked.headers.get('retry-after')).toBeTruthy();
	});

	it('checks the setup body', async () => {
		const { app } = build();
		const short = await call(app, 'POST', '/auth/setup', { email: 'ana@example.com', password: 'short' });
		expect(short.status).toBe(400);
	});

	it('limits failed /login and /login/code attempts per IP alongside per-email limits', async () => {
		const { app } = build({ addressOf: (c) => c.req.header('x-forwarded-for') ?? null });
		const { token } = (await (await call(app, 'POST', '/auth/setup', ana)).json()) as { token: string };
		const ip1 = { 'x-forwarded-for': '1.2.3.4' };
		const ip2 = { 'x-forwarded-for': '5.6.7.8' };

		// 30 failed logins across 30 distinct emails from ip1 trigger the per-IP limit, even for valid credentials
		for (let i = 0; i < 30; i++) {
			expect((await call(app, 'POST', '/auth/login', { email: `spray${i}@example.com`, password: 'nope nope' }, undefined, ip1)).status).toBe(401);
		}
		const blockedLogin = await call(app, 'POST', '/auth/login', ana, undefined, ip1);
		expect(blockedLogin.status).toBe(429);
		expect(blockedLogin.headers.get('retry-after')).toBeTruthy();

		// Another IP is unaffected and successful logins do not exhaust the failure limit
		for (let i = 0; i < 35; i++) {
			expect((await call(app, 'POST', '/auth/login', ana, undefined, ip2)).status).toBe(200);
		}

		// Enable 2FA and verify per-IP limiting on /login/code
		await call(app, 'POST', '/auth/two-factor/setup', undefined, token);
		const secret = Buffer.from((db.prepare('SELECT totp_secret FROM users').get() as { totp_secret: string }).totp_secret, 'base64');
		const step = Math.floor(Date.now() / 30_000);
		await call(app, 'POST', '/auth/two-factor/enable', { code: totp(secret, step), password: ana.password }, token);
		const { ticket } = (await (await call(app, 'POST', '/auth/login', ana, undefined, ip2)).json()) as { ticket: string };

		const ip3 = { 'x-forwarded-for': '9.9.9.9' };
		for (let i = 0; i < 30; i++) {
			expect((await call(app, 'POST', '/auth/login/code', { ticket: 'bad-ticket', code: '000000' }, undefined, ip3)).status).toBe(401);
		}
		const blockedCode = await call(app, 'POST', '/auth/login/code', { ticket, code: totp(secret, step + 1) }, undefined, ip3);
		expect(blockedCode.status).toBe(429);
		expect(blockedCode.headers.get('retry-after')).toBeTruthy();

		// ip2 can still finish the valid ticket
		expect((await call(app, 'POST', '/auth/login/code', { ticket, code: totp(secret, step + 1) }, undefined, ip2)).status).toBe(200);
	});

	it('clears the per-email failure counter on login without clearing the per-IP bucket', async () => {
		const { app } = build({ addressOf: (c) => c.req.header('x-forwarded-for') ?? null });
		await call(app, 'POST', '/auth/setup', ana);
		const ip1 = { 'x-forwarded-for': '1.2.3.4' };
		const ip2 = { 'x-forwarded-for': '5.6.7.8' };

		// 25 failures across other emails + 4 failures on ana leaves ip1 at 29/30 and ana at 4/5
		for (let i = 0; i < 25; i++) {
			expect((await call(app, 'POST', '/auth/login', { email: `other${i}@example.com`, password: 'nope nope' }, undefined, ip1)).status).toBe(401);
		}
		for (let i = 0; i < 4; i++) {
			expect((await call(app, 'POST', '/auth/login', { email: ana.email, password: 'nope nope' }, undefined, ip1)).status).toBe(401);
		}

		// Successful login clears ana's per-email failure counter, not ip1's per-IP counter
		expect((await call(app, 'POST', '/auth/login', ana, undefined, ip1)).status).toBe(200);

		// Ana can fail 4 times again from ip2 without hitting the 5-failure email lock
		for (let i = 0; i < 4; i++) {
			expect((await call(app, 'POST', '/auth/login', { email: ana.email, password: 'nope nope' }, undefined, ip2)).status).toBe(401);
		}

		// One more failure from ip1 reaches 30 and locks ip1 even for valid credentials
		expect((await call(app, 'POST', '/auth/login', { email: 'one-more@example.com', password: 'nope nope' }, undefined, ip1)).status).toBe(401);
		expect((await call(app, 'POST', '/auth/login', ana, undefined, ip1)).status).toBe(429);
	});
});

describe('two-factor', () => {
	it('is set up with a code, then asked for after the password, and a backup code works once', async () => {
		const { app } = build();
		const { token } = (await (await call(app, 'POST', '/auth/setup', ana)).json()) as { token: string };
		const setup = (await (await call(app, 'POST', '/auth/two-factor/setup', undefined, token)).json()) as { secret: string; uri: string };
		expect(setup.uri).toContain('issuer=Test%20App');
		const secret = Buffer.from((db.prepare('SELECT totp_secret FROM users').get() as { totp_secret: string }).totp_secret, 'base64');
		const step = Math.floor(Date.now() / 30_000);
		const enabled = await call(app, 'POST', '/auth/two-factor/enable', { code: totp(secret, step), password: ana.password }, token);
		const { backupCodes } = (await enabled.json()) as { backupCodes: string[] };
		expect(backupCodes).toHaveLength(10);

		const first = (await (await call(app, 'POST', '/auth/login', ana)).json()) as { twoFactor: boolean; ticket: string; token?: string };
		expect(first).toMatchObject({ twoFactor: true });
		expect(first.token).toBeUndefined();
		expect((await call(app, 'POST', '/auth/login/code', { ticket: first.ticket, code: '000000' })).status).toBe(401);
		const done = await call(app, 'POST', '/auth/login/code', { ticket: first.ticket, code: totp(secret, step + 1) });
		expect(done.status).toBe(200);
		expect(((await done.json()) as { token: string }).token).toBeTruthy();

		const again = (await (await call(app, 'POST', '/auth/login', ana)).json()) as { ticket: string };
		expect((await call(app, 'POST', '/auth/login/code', { ticket: again.ticket, code: backupCodes[0] })).status).toBe(200);
		const third = (await (await call(app, 'POST', '/auth/login', ana)).json()) as { ticket: string };
		expect((await call(app, 'POST', '/auth/login/code', { ticket: third.ticket, code: backupCodes[0] })).status).toBe(401);
	});

	it('asks the host whether it is required', async () => {
		const { app } = build({ twoFactorRequired: true });
		const { token } = (await (await call(app, 'POST', '/auth/setup', ana)).json()) as { token: string };
		const me = (await (await call(app, 'GET', '/auth/me', undefined, token)).json()) as { twoFactor: { required: boolean } };
		expect(me.twoFactor.required).toBe(true);
	});

	it('requires password confirmation when enabling or disabling 2FA and revokes other sessions and pending tickets', async () => {
		const { app, auth } = build();
		const { token: t1 } = (await (await call(app, 'POST', '/auth/setup', ana)).json()) as { token: string };
		const { token: t2 } = (await (await call(app, 'POST', '/auth/login', ana)).json()) as { token: string };

		await call(app, 'POST', '/auth/two-factor/setup', undefined, t1);
		const secret = Buffer.from((db.prepare('SELECT totp_secret FROM users').get() as { totp_secret: string }).totp_secret, 'base64');
		const step = Math.floor(Date.now() / 30_000);

		// Missing or wrong password must be rejected without burning the code or revoking t2
		expect((await call(app, 'POST', '/auth/two-factor/enable', { code: totp(secret, step) }, t1)).status).toBe(401);
		expect((await call(app, 'POST', '/auth/two-factor/enable', { code: totp(secret, step), password: 'wrong wrong' }, t1)).status).toBe(401);
		expect((await call(app, 'GET', '/auth/me', undefined, t2)).status).toBe(200);

		// Correct password + code enables 2FA, keeps t1, revokes t2
		const enabled = await call(app, 'POST', '/auth/two-factor/enable', { code: totp(secret, step), password: ana.password }, t1);
		expect(enabled.status).toBe(200);
		expect((await call(app, 'GET', '/auth/me', undefined, t1)).status).toBe(200);
		expect((await call(app, 'GET', '/auth/me', undefined, t2)).status).toBe(401);

		// Start another session and a pending 2FA ticket
		const { ticket: pending } = (await (await call(app, 'POST', '/auth/login', ana)).json()) as { ticket: string };
		const { ticket: t3Ticket } = (await (await call(app, 'POST', '/auth/login', ana)).json()) as { ticket: string };
		const { token: t3 } = (await (await call(app, 'POST', '/auth/login/code', { ticket: t3Ticket, code: totp(secret, step + 1) })).json()) as { token: string };

		// Disabling 2FA without password or with wrong password must fail without consuming backup code or revoking t3
		const { backupCodes } = (await enabled.json()) as { backupCodes: string[] };
		expect((await call(app, 'POST', '/auth/two-factor/disable', { code: backupCodes[0] }, t1)).status).toBe(401);
		expect((await call(app, 'POST', '/auth/two-factor/disable', { code: backupCodes[0], password: 'wrong wrong' }, t1)).status).toBe(401);
		expect((await call(app, 'GET', '/auth/me', undefined, t3)).status).toBe(200);

		// Disabling 2FA with password + code succeeds, keeps t1, revokes t3 and pending ticket
		expect((await call(app, 'POST', '/auth/two-factor/disable', { code: backupCodes[0], password: ana.password }, t1)).status).toBe(204);
		expect((await call(app, 'GET', '/auth/me', undefined, t1)).status).toBe(200);
		expect((await call(app, 'GET', '/auth/me', undefined, t3)).status).toBe(401);
		expect(await auth.ticketUser(pending)).toBeUndefined();
		const pendingRes = await call(app, 'POST', '/auth/login/code', { ticket: pending, code: '000000' });
		expect([pendingRes.status, await pendingRes.json()]).toEqual([401, { error: 'login_expired' }]);
	});

	it('requires a recent sign-in for passwordless accounts when enabling or disabling 2FA', async () => {
		const { auth } = build();
		let state = '';
		const client: OAuthClient = {
			authorizationUrl: async (_p, flow) => ((state = flow.state), `https://idp.test/auth?state=${flow.state}`),
			complete: async () => ({ subject: 'o1', email: 'oauth2fa@example.com', emailVerified: true }),
		};
		const oauth = createOAuth<User>(db, {
			auth,
			providers: { google: { type: 'google', clientId: 'id', clientSecret: 'secret' } },
			urls: { page: () => 'https://app.test/cb', api: () => 'https://app.test/api/cb' },
			client,
		});
		const host = new Hono().route('/auth', auth.routes).route('/auth', oauth.routes);
		const signIn = async () => {
			const { binding } = (await (await call(host, 'POST', '/auth/oauth/google/start', {})).json()) as { binding: string };
			return ((await (await call(host, 'POST', '/auth/oauth/google/finish', { callbackUrl: `https://app.test/cb?state=${state}&code=1`, binding })).json()) as { token: string }).token;
		};
		const t1 = await signIn();
		const t2 = await signIn();
		await call(host, 'POST', '/auth/two-factor/setup', undefined, t1);
		const secret = Buffer.from((db.prepare('SELECT totp_secret FROM users').get() as { totp_secret: string }).totp_secret, 'base64');
		const step = Math.floor(Date.now() / 30_000);

		// Session > 10 minutes old is rejected with 403 sign_in_again
		db.prepare('UPDATE sessions SET created_at = ?').run(new Date(Date.now() - 86_400_000).toISOString());
		expect((await call(host, 'POST', '/auth/two-factor/enable', { code: totp(secret, step) }, t1)).status).toBe(403);
		expect((await call(host, 'GET', '/auth/me', undefined, t2)).status).toBe(200);

		// Fresh session succeeds and revokes t2
		db.prepare('UPDATE sessions SET created_at = ?').run(new Date(Date.now()).toISOString());
		const enabled = await call(host, 'POST', '/auth/two-factor/enable', { code: totp(secret, step) }, t1);
		expect(enabled.status).toBe(200);
		expect((await call(host, 'GET', '/auth/me', undefined, t1)).status).toBe(200);
		expect((await call(host, 'GET', '/auth/me', undefined, t2)).status).toBe(401);

		const { backupCodes } = (await enabled.json()) as { backupCodes: string[] };
		db.prepare('UPDATE sessions SET created_at = ?').run(new Date(Date.now() - 86_400_000).toISOString());
		expect((await call(host, 'POST', '/auth/two-factor/disable', { code: backupCodes[0] }, t1)).status).toBe(403);
		db.prepare('UPDATE sessions SET created_at = ?').run(new Date(Date.now()).toISOString());
		expect((await call(host, 'POST', '/auth/two-factor/disable', { code: backupCodes[0] }, t1)).status).toBe(204);
	});
});

describe('invites', () => {
	it('makes an account from what the invite carries, once', async () => {
		const { app } = build();
		await call(app, 'POST', '/auth/setup', ana);
		const { token } = await createInvites(db).issue('ed@example.com', { role: 'editor' });
		expect(await (await call(app, 'GET', `/auth/invite/${token}`)).json()).toEqual({ email: 'ed@example.com', role: 'editor', reset: false });
		const accepted = await call(app, 'POST', `/auth/invite/${token}`, { password: 'another secret' });
		expect(accepted.status).toBe(201);
		expect(((await accepted.json()) as { user: User }).user).toMatchObject({ email: 'ed@example.com', role: 'editor' });
		expect(events.at(-1)).toMatchObject({ action: 'user.join', actor: 'ed@example.com', details: { role: 'editor' } });
		expect((await call(app, 'POST', `/auth/invite/${token}`, { password: 'another secret' })).status).toBe(404);
	});

	it('makes no account when the host refuses, and no column default slips in', async () => {
		const { app } = build();
		await call(app, 'POST', '/auth/setup', ana);
		const refusing = createAuth<User>(db, { issuer: 'x', columns: ['role'], me: () => ({}), newAccount: () => null });
		const other = new Hono().route('/auth', refusing.routes);
		const { token } = await createInvites(db).issue('ed@example.com', { role: 'editor' });
		const res = await call(other, 'POST', `/auth/invite/${token}`, { password: 'another secret' });
		expect(res.status).toBe(403);
		expect(db.prepare('SELECT count(*) AS n FROM users').get()).toEqual({ n: 1 });
	});

	it('sets a new password from a reset invite, and ends the old sessions', async () => {
		const { app } = build();
		const { token: session, user } = (await (await call(app, 'POST', '/auth/setup', ana)).json()) as { token: string; user: User };
		const { token } = await createInvites(db).issue(ana.email, {}, { userId: user.id });
		expect(((await (await call(app, 'GET', `/auth/invite/${token}`)).json()) as { reset: boolean }).reset).toBe(true);
		expect((await call(app, 'POST', `/auth/invite/${token}`, { password: 'brand new pass' })).status).toBe(200);
		expect((await call(app, 'GET', '/auth/me', undefined, session)).status).toBe(401);
		expect((await call(app, 'POST', '/auth/login', { email: ana.email, password: 'brand new pass' })).status).toBe(200);
	});
});

describe('emailed links', () => {
	it('answers the same for an unknown email, and sends a link that resets the password once', async () => {
		const { app } = build();
		await call(app, 'POST', '/auth/setup', ana);
		expect((await call(app, 'POST', '/auth/password-reset', { email: 'who@example.com' })).status).toBe(202);
		expect(sent).toEqual([]);
		expect((await call(app, 'POST', '/auth/password-reset', { email: ana.email })).status).toBe(202);
		const link = sent[0].text.match(/https:\/\/app\.test\/reset\?token=(\S+)/)![1];
		expect((await call(app, 'POST', '/auth/password-reset/confirm', { token: link, password: 'brand new pass' })).status).toBe(200);
		expect((await call(app, 'POST', '/auth/password-reset/confirm', { token: link, password: 'brand new pass' })).status).toBe(404);
		expect((await call(app, 'POST', '/auth/login', { email: ana.email, password: 'brand new pass' })).status).toBe(200);
	});

	it('signs in with a magic link', async () => {
		const { app } = build();
		await call(app, 'POST', '/auth/setup', ana);
		await call(app, 'POST', '/auth/magic-link', { email: ana.email });
		const link = sent[0].text.match(/magic\?token=(\S+)/)![1];
		const res = await call(app, 'POST', '/auth/magic-link/confirm', { token: link });
		expect(res.status).toBe(200);
		expect(((await res.json()) as { token: string }).token).toBeTruthy();
	});
});

describe('external logins', () => {
	it('lets the host say who a request is from, and sends its refusals with their status', async () => {
		const auth = createAuth<User>(db, {
			issuer: 'x',
			me: () => ({}),
			newAccount: () => ({}),
			external: async (request) =>
				request.headers.get('x-who') === 'nobody' ? { refused: 'no_role', status: 403 } : request.headers.get('x-who') ? { user: { id: 'o1', email: request.headers.get('x-who')!, role: 'x' } } : null,
		});
		const app = new Hono().route('/auth', auth.routes);
		const me = await app.request('/auth/me', { headers: { 'x-who': 'proxy@example.com' } });
		expect(await me.json()).toMatchObject({ user: { email: 'proxy@example.com' }, outside: true });
		const refused = await app.request('/auth/me', { headers: { 'x-who': 'nobody' } });
		expect(refused.status).toBe(403);
		expect(await refused.json()).toEqual({ error: 'no_role' });
	});
});

const clientData = (challenge: string) => Buffer.from(JSON.stringify({ challenge })).toString('base64url');

describe('passkeys', () => {
	it('registers one with the password, then signs in with it', async () => {
		const { app, auth } = build();
		const { token } = (await (await call(app, 'POST', '/auth/setup', ana)).json()) as { token: string };
		let n = 0;
		let counter = 0;
		const webauthn: WebAuthn = {
			registrationOptions: async () => ({ challenge: `reg${++n}` }),
			verifyRegistration: async () => ({ id: 'cred1', publicKey: Buffer.from('key'), counter: 0, transports: ['internal'] }),
			authenticationOptions: async () => ({ challenge: `auth${++n}` }),
			verifyAuthentication: async () => ({ counter: ++counter }),
		};
		const passkeys = createPasskeys(db, {
			settings: { rpId: 'app.test', rpName: 'Test App', origins: ['https://app.test'] },
			realm: userRealm,
			webauthn,
			personById: async (id) => await auth.accountById(id),
			sessionUser: async (t) => await auth.userForToken(t),
			startSession: async (c, user, via) => await auth.signIn(c, user as User, via, true),
			ticketUser: async (t) => await auth.ticketUser(t),
			finishTicket: async (c, t, user, via) => await auth.finishTicket(c, t, user as User, via),
			confirm: (c, user, password) => auth.confirm(c, user as User, password),
			revokeTickets: async (id) => await auth.revokeTickets(id),
			onEvent: (_c, e) => events.push(e),
		});
		const host = new Hono().route('/auth', auth.routes).route('/auth', passkeys.routes);

		const { challenge } = (await (await call(host, 'POST', '/auth/passkeys/options', undefined, token)).json()) as { challenge: string };
		const response = { id: 'cred1', response: { clientDataJSON: clientData(challenge) } };
		expect((await call(host, 'POST', '/auth/passkeys', { response, password: 'wrong wrong', name: 'Laptop' }, token)).status).toBe(401);
		const added = await call(host, 'POST', '/auth/passkeys', { response, password: ana.password, name: 'Laptop' }, token);
		expect(added.status).toBe(201);
		// the challenge was used up
		expect((await call(host, 'POST', '/auth/passkeys', { response, password: ana.password }, token)).status).toBe(400);
		expect(await (await call(host, 'GET', '/auth/passkeys', undefined, token)).json()).toMatchObject([{ credential_id: 'cred1', name: 'Laptop' }]);

		const options = (await (await call(host, 'POST', '/auth/passkey/options')).json()) as { challenge: string };
		const login = await call(host, 'POST', '/auth/passkey/login', { response: { id: 'cred1', response: { clientDataJSON: clientData(options.challenge) } } });
		expect(login.status).toBe(200);
		const { token: otherSession } = (await login.json()) as { token: string };
		expect(otherSession).toBeTruthy();
		expect(events.map((e) => e.action)).toContain('auth.passkey_added');

		// Removing a passkey requires password confirmation and revokes other sessions and pending tickets
		await call(host, 'POST', '/auth/two-factor/setup', undefined, token);
		const secret = Buffer.from((db.prepare('SELECT totp_secret FROM users').get() as { totp_secret: string }).totp_secret, 'base64');
		const step = Math.floor(Date.now() / 30_000);
		await call(host, 'POST', '/auth/two-factor/enable', { code: totp(secret, step), password: ana.password }, token);
		const { token: freshOther } = (await (await call(host, 'POST', '/auth/passkey/login', { response: { id: 'cred1', response: { clientDataJSON: clientData((await (await call(host, 'POST', '/auth/passkey/options')).json() as { challenge: string }).challenge) } } })).json()) as { token: string };
		const { ticket: pendingTicket } = (await (await call(host, 'POST', '/auth/login', ana)).json()) as { ticket: string };

		expect((await call(host, 'DELETE', '/auth/passkeys/cred1', undefined, token)).status).toBe(401);
		expect((await call(host, 'DELETE', '/auth/passkeys/cred1', { password: 'wrong wrong' }, token)).status).toBe(401);
		expect((await call(host, 'GET', '/auth/me', undefined, freshOther)).status).toBe(200);
		expect((await call(host, 'DELETE', '/auth/passkeys/missing', { password: ana.password }, token)).status).toBe(404);
		expect((await call(host, 'GET', '/auth/me', undefined, freshOther)).status).toBe(200);
		expect((await call(host, 'DELETE', '/auth/passkeys/cred1', { password: ana.password }, token)).status).toBe(204);
		expect((await call(host, 'GET', '/auth/me', undefined, token)).status).toBe(200);
		expect((await call(host, 'GET', '/auth/me', undefined, freshOther)).status).toBe(401);
		expect(await auth.ticketUser(pendingTicket)).toBeUndefined();
		expect(await (await call(host, 'GET', '/auth/passkeys', undefined, token)).json()).toEqual([]);
		void otherSession;
	});

	it('requires a recent sign-in to remove a passkey on a passwordless account and revokes other sessions', async () => {
		const { auth } = build();
		let state = '';
		let n = 0;
		const oauth = createOAuth<User>(db, {
			auth,
			providers: { google: { type: 'google', clientId: 'id', clientSecret: 'secret' } },
			urls: { page: () => 'https://app.test/cb', api: () => 'https://app.test/api/cb' },
			client: {
				authorizationUrl: async (_p, flow) => ((state = flow.state), `https://idp.test/auth?state=${flow.state}`),
				complete: async () => ({ subject: 'g-pk', email: 'pk@example.com', emailVerified: true }),
			},
		});
		const passkeys = createPasskeys(db, {
			settings: { rpId: 'app.test', rpName: 'Test App', origins: ['https://app.test'] },
			realm: userRealm,
			webauthn: {
				registrationOptions: async () => ({ challenge: `reg${++n}` }),
				verifyRegistration: async () => ({ id: 'cred-np', publicKey: Buffer.from('key'), counter: 0, transports: ['internal'] }),
				authenticationOptions: async () => ({ challenge: `auth${++n}` }),
				verifyAuthentication: async () => ({ counter: ++n }),
			},
			personById: async (id) => await auth.accountById(id),
			sessionUser: async (t) => await auth.userForToken(t),
			startSession: async (c, user, via) => await auth.signIn(c, user as User, via, true),
			ticketUser: async (t) => await auth.ticketUser(t),
			finishTicket: async (c, t, user, via) => await auth.finishTicket(c, t, user as User, via),
			confirm: (c, user, password) => auth.confirm(c, user as User, password),
			revokeTickets: async (id) => await auth.revokeTickets(id),
		});
		const host = new Hono().route('/auth', auth.routes).route('/auth', oauth.routes).route('/auth', passkeys.routes);

		const signIn = async () => {
			const { binding } = (await (await call(host, 'POST', '/auth/oauth/google/start', {})).json()) as { binding: string };
			return ((await (await call(host, 'POST', '/auth/oauth/google/finish', { callbackUrl: `https://app.test/cb?state=${state}&code=1`, binding })).json()) as { token: string }).token;
		};
		const t1 = await signIn();
		const t2 = await signIn();
		const { challenge } = (await (await call(host, 'POST', '/auth/passkeys/options', undefined, t1)).json()) as { challenge: string };
		expect((await call(host, 'POST', '/auth/passkeys', { response: { id: 'cred-np', response: { clientDataJSON: clientData(challenge) } }, name: 'Key' }, t1)).status).toBe(201);

		// Stale session (> 10 min) gets 403 sign_in_again
		db.prepare('UPDATE sessions SET created_at = ?').run(new Date(Date.now() - 86_400_000).toISOString());
		expect((await call(host, 'DELETE', '/auth/passkeys/cred-np', undefined, t1)).status).toBe(403);
		expect((await call(host, 'GET', '/auth/me', undefined, t2)).status).toBe(200);

		// Fresh session removes the passkey and revokes t2
		db.prepare('UPDATE sessions SET created_at = ?').run(new Date(Date.now()).toISOString());
		expect((await call(host, 'DELETE', '/auth/passkeys/cred-np', undefined, t1)).status).toBe(204);
		expect((await call(host, 'GET', '/auth/me', undefined, t1)).status).toBe(200);
		expect((await call(host, 'GET', '/auth/me', undefined, t2)).status).toBe(401);
	});
});

describe('providers', () => {
	const providers = { google: { type: 'google', clientId: 'id', clientSecret: 'secret' } } as const;
	const urls = { page: (name: string) => `https://app.test/login/oauth/${name}/callback`, api: (name: string) => `https://app.test/auth/oauth/${name}/callback` };

	function withClient(who: { subject: string; email: string | null; emailVerified: boolean }, refuse = false) {
		const { app, auth } = build({ refuseProviders: refuse });
		let state = '';
		const client: OAuthClient = {
			authorizationUrl: async (_provider, flow) => ((state = flow.state), `https://google.test/auth?state=${flow.state}`),
			complete: async () => who,
		};
		const oauth = createOAuth<User>(db, { auth, providers, urls, client, onEvent: (_c, e) => events.push(e) });
		const host = new Hono().route('/auth', auth.routes).route('/auth', oauth.routes);
		const signIn = async () => {
			const { binding } = (await (await call(host, 'POST', '/auth/oauth/google/start', {})).json()) as { binding: string };
			return call(host, 'POST', '/auth/oauth/google/finish', { callbackUrl: `https://app.test/login/oauth/google/callback?state=${state}&code=1`, binding });
		};
		return { host, signIn, oauth };
	}

	it('lists the providers for the login page', () => {
		expect(withClient({ subject: 's', email: null, emailVerified: false }).oauth.list()).toEqual([{ name: 'google', label: 'Google' }]);
	});

	it('makes an account for a person the provider vouches for, then finds them again by their identity', async () => {
		const { signIn } = withClient({ subject: 'g1', email: 'new@example.com', emailVerified: true });
		const first = await signIn();
		expect(first.status).toBe(200);
		expect(((await first.json()) as { user: User }).user).toMatchObject({ email: 'new@example.com', role: 'member' });
		expect(events.find((e) => e.action === 'user.join')).toMatchObject({ details: { role: 'member', provider: 'google' } });
		const second = await signIn();
		expect(((await second.json()) as { user: User }).user.email).toBe('new@example.com');
		expect(db.prepare('SELECT count(*) AS n FROM users').get()).toEqual({ n: 1 });
	});

	it('does not match an existing account by an email the provider does not vouch for', async () => {
		const { host, signIn } = withClient({ subject: 'g2', email: ana.email, emailVerified: false });
		await call(host, 'POST', '/auth/setup', ana);
		expect((await signIn()).status).toBe(403);
	});

	it('refuses when the host has no account for the person', async () => {
		const { signIn } = withClient({ subject: 'g3', email: 'new@example.com', emailVerified: true }, true);
		const res = await signIn();
		expect(res.status).toBe(403);
		expect(await res.json()).toEqual({ error: 'no_account' });
		expect(db.prepare('SELECT count(*) AS n FROM users').get()).toEqual({ n: 0 });
	});

	it('answers that there is nothing without urls', async () => {
		const { auth } = build();
		const oauth = createOAuth<User>(db, { auth, providers });
		const res = await new Hono().route('/', oauth.routes).request('/oauth/google/start', { method: 'POST' });
		expect(res.status).toBe(404);
	});

	it('requires password confirmation (or recent sign-in for passwordless accounts) when removing a provider, and revokes other sessions and tickets', async () => {
		const { auth } = build();
		let state = '';
		let who = { subject: 'g-link', email: 'other@example.com', emailVerified: true };
		const client: OAuthClient = {
			authorizationUrl: async (_provider, flow) => ((state = flow.state), `https://google.test/auth?state=${flow.state}`),
			complete: async () => who,
		};
		const twoProviders = {
			google: { type: 'google', clientId: 'id', clientSecret: 'secret' },
			github: { type: 'github', clientId: 'id2', clientSecret: 'secret2' },
		} as const;
		const oauth = createOAuth<User>(db, { auth, providers: twoProviders, urls, client });
		const host = new Hono().route('/auth', auth.routes).route('/auth', oauth.routes);

		// Password account: link google, open a second session + pending 2FA ticket, then unlink
		const { token: t1 } = (await (await call(host, 'POST', '/auth/setup', ana)).json()) as { token: string };
		const startLink = (await (await call(host, 'POST', '/auth/oauth/google/start', { link: true }, t1)).json()) as { binding: string };
		expect((await call(host, 'POST', '/auth/oauth/google/finish', { callbackUrl: `https://app.test/login/oauth/google/callback?state=${state}&code=1`, binding: startLink.binding })).status).toBe(200);

		await call(host, 'POST', '/auth/two-factor/setup', undefined, t1);
		const secret = Buffer.from((db.prepare('SELECT totp_secret FROM users').get() as { totp_secret: string }).totp_secret, 'base64');
		const step = Math.floor(Date.now() / 30_000);
		await call(host, 'POST', '/auth/two-factor/enable', { code: totp(secret, step), password: ana.password }, t1);
		const { ticket: pending } = (await (await call(host, 'POST', '/auth/login', ana)).json()) as { ticket: string };
		const { ticket: loginTicket } = (await (await call(host, 'POST', '/auth/login', ana)).json()) as { ticket: string };
		const { token: session2 } = (await (await call(host, 'POST', '/auth/login/code', { ticket: loginTicket, code: totp(secret, step + 1) })).json()) as { token: string };

		expect((await call(host, 'DELETE', '/auth/identities/google', undefined, t1)).status).toBe(401);
		expect((await call(host, 'DELETE', '/auth/identities/google', { password: 'wrong wrong' }, t1)).status).toBe(401);
		expect((await call(host, 'GET', '/auth/me', undefined, session2)).status).toBe(200);

		expect((await call(host, 'DELETE', '/auth/identities/google', { password: ana.password }, t1)).status).toBe(204);
		expect((await call(host, 'GET', '/auth/me', undefined, t1)).status).toBe(200);
		expect((await call(host, 'GET', '/auth/me', undefined, session2)).status).toBe(401);
		expect(await auth.ticketUser(pending)).toBeUndefined();
		const pendingRes = await call(host, 'POST', '/auth/login/code', { ticket: pending, code: '000000' });
		expect([pendingRes.status, await pendingRes.json()]).toEqual([401, { error: 'login_expired' }]);

		// Passwordless account: recent sign-in (< 10 min) works, stale sign-in (> 10 min) gets 403 sign_in_again
		who = { subject: 'g-nopass', email: 'nopass@example.com', emailVerified: true };
		const start1 = (await (await call(host, 'POST', '/auth/oauth/google/start', {})).json()) as { binding: string };
		const { token: p1 } = (await (await call(host, 'POST', '/auth/oauth/google/finish', { callbackUrl: `https://app.test/login/oauth/google/callback?state=${state}&code=1`, binding: start1.binding })).json()) as { token: string };
		const start2 = (await (await call(host, 'POST', '/auth/oauth/google/start', {})).json()) as { binding: string };
		const { token: p2 } = (await (await call(host, 'POST', '/auth/oauth/google/finish', { callbackUrl: `https://app.test/login/oauth/google/callback?state=${state}&code=1`, binding: start2.binding })).json()) as { token: string };

		who = { subject: 'gh-nopass', email: 'nopass@example.com', emailVerified: true };
		const linkGh = (await (await call(host, 'POST', '/auth/oauth/github/start', { link: true }, p1)).json()) as { binding: string };
		expect((await call(host, 'POST', '/auth/oauth/github/finish', { callbackUrl: `https://app.test/login/oauth/github/callback?state=${state}&code=1`, binding: linkGh.binding })).status).toBe(200);

		// Make p1 older than 10 minutes -> 403 sign_in_again
		db.prepare('UPDATE sessions SET created_at = ? WHERE expires_at > ?').run(new Date(Date.now() - 86_400_000).toISOString(), new Date().toISOString());
		expect((await call(host, 'DELETE', '/auth/identities/github', undefined, p1)).status).toBe(403);
		expect((await call(host, 'GET', '/auth/me', undefined, p2)).status).toBe(200);

		// Make p1 fresh again -> succeeds and revokes p2
		db.prepare('UPDATE sessions SET created_at = ?').run(new Date(Date.now()).toISOString());
		expect((await call(host, 'DELETE', '/auth/identities/github', undefined, p1)).status).toBe(204);
		expect((await call(host, 'GET', '/auth/me', undefined, p1)).status).toBe(200);
		expect((await call(host, 'GET', '/auth/me', undefined, p2)).status).toBe(401);
	});
});
