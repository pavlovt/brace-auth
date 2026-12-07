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
function build({ refuseProviders = false, twoFactorRequired = false }: { refuseProviders?: boolean; twoFactorRequired?: boolean } = {}) {
	db.exec("ALTER TABLE users ADD COLUMN role TEXT NOT NULL DEFAULT 'admin'");
	const auth = createAuth<User>(db, {
		issuer: 'Test App',
		columns: ['role'],
		me: (user) => ({ greeting: `hello ${user.role}` }),
		newAccount: (how) => (how.via === 'setup' ? { role: 'admin' } : how.via === 'invite' ? { role: String(how.data.role) } : refuseProviders ? null : { role: 'member' }),
		twoFactorRequired: () => twoFactorRequired,
		status: { theme: 'dark' },
		links: { tokens: createTokens(db), magic: true, url: (kind, token) => `https://app.test/${kind}?token=${token}`, send: (to, _subject, text) => sent.push({ to, text }) },
		onEvent: (_c, e) => events.push(e),
	});
	const app = new Hono();
	app.route('/auth', auth.routes);
	return { app, auth };
}

const call = (app: Hono, method: string, path: string, body?: unknown, token?: string) =>
	app.request(path, {
		method,
		headers: { ...(body === undefined ? {} : { 'content-type': 'application/json' }), ...(token ? { authorization: `Bearer ${token}` } : {}) },
		body: body === undefined ? undefined : JSON.stringify(body),
	});

beforeEach(() => {
	db = new DatabaseSync(':memory:');
	db.exec('PRAGMA foreign_keys = ON');
	createTables(db);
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
});

describe('two-factor', () => {
	it('is set up with a code, then asked for after the password, and a backup code works once', async () => {
		const { app } = build();
		const { token } = (await (await call(app, 'POST', '/auth/setup', ana)).json()) as { token: string };
		const setup = (await (await call(app, 'POST', '/auth/two-factor/setup', undefined, token)).json()) as { secret: string; uri: string };
		expect(setup.uri).toContain('issuer=Test%20App');
		const secret = Buffer.from((db.prepare('SELECT totp_secret FROM users').get() as { totp_secret: string }).totp_secret, 'base64');
		const step = Math.floor(Date.now() / 30_000);
		const enabled = await call(app, 'POST', '/auth/two-factor/enable', { code: totp(secret, step) }, token);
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
});

describe('invites', () => {
	it('makes an account from what the invite carries, once', async () => {
		const { app } = build();
		await call(app, 'POST', '/auth/setup', ana);
		const { token } = createInvites(db).issue('ed@example.com', { role: 'editor' });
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
		const { token } = createInvites(db).issue('ed@example.com', { role: 'editor' });
		const res = await call(other, 'POST', `/auth/invite/${token}`, { password: 'another secret' });
		expect(res.status).toBe(403);
		expect(db.prepare('SELECT count(*) AS n FROM users').get()).toEqual({ n: 1 });
	});

	it('sets a new password from a reset invite, and ends the old sessions', async () => {
		const { app } = build();
		const { token: session, user } = (await (await call(app, 'POST', '/auth/setup', ana)).json()) as { token: string; user: User };
		const { token } = createInvites(db).issue(ana.email, {}, { userId: user.id });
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
		const webauthn: WebAuthn = {
			registrationOptions: async () => ({ challenge: `reg${++n}` }),
			verifyRegistration: async () => ({ id: 'cred1', publicKey: Buffer.from('key'), counter: 0, transports: ['internal'] }),
			authenticationOptions: async () => ({ challenge: `auth${++n}` }),
			verifyAuthentication: async () => ({ counter: 1 }),
		};
		const passkeys = createPasskeys(db, {
			settings: { rpId: 'app.test', rpName: 'Test App', origins: ['https://app.test'] },
			realm: userRealm,
			webauthn,
			personById: (id) => auth.accountById(id),
			sessionUser: (t) => auth.userForToken(t),
			startSession: (c, user, via) => auth.signIn(c, user as User, via, true),
			ticketUser: (t) => auth.ticketUser(t),
			finishTicket: (c, t, user, via) => auth.finishTicket(c, t, user as User, via),
			confirm: (c, user, password) => auth.confirm(c, user as User, password),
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
		expect(((await login.json()) as { token: string }).token).toBeTruthy();
		expect(events.map((e) => e.action)).toContain('auth.passkey_added');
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
});
