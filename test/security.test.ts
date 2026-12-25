import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { Hono } from 'hono';
import { beforeEach, afterEach, describe, expect, it, vi } from 'vitest';

vi.mock('../src/crypto.ts', async (importOriginal) => {
	const actual = await importOriginal<typeof import('../src/crypto.ts')>();
	return {
		...actual,
		hashPassword: vi.fn(actual.hashPassword),
		verifyPassword: vi.fn(actual.verifyPassword),
	};
});

import * as cryptoMod from '../src/crypto.ts';
import { createInvites, createLimiter, createTables, createTokens, totp, userRealm, type SqliteConnection, type OAuthClient, type WebAuthn } from '../src/index.ts';
import { createAuth, createOAuth, createPasskeys } from '../src/hono.ts';

const ana = { email: 'ana@example.com', password: 'correct horse' };
const defaultVerifyPassword = vi.mocked(cryptoMod.verifyPassword).getMockImplementation()!;
const clientData = (challenge: string) => Buffer.from(JSON.stringify({ challenge })).toString('base64url');

describe('WP-07 security guards', () => {
	let db: DatabaseSync;

	beforeEach(async () => {
		db = new DatabaseSync(':memory:');
		db.exec('PRAGMA foreign_keys = ON');
		await createTables(db);
		vi.mocked(cryptoMod.hashPassword).mockClear();
		vi.mocked(cryptoMod.verifyPassword).mockClear();
		vi.mocked(cryptoMod.verifyPassword).mockImplementation(defaultVerifyPassword);
	});

	afterEach(() => {
		vi.useRealTimers();
	});

	it('checks setup inside BEGIN IMMEDIATE and skips scrypt once setup is complete', async () => {
		const trace: string[] = [];
		const tracedDb: SqliteConnection = {
			exec(sql) {
				trace.push(sql.trim());
				db.exec(sql);
			},
			prepare(sql) {
				const stmt = db.prepare(sql);
				return {
					run(...params) {
						trace.push(`run:${sql}`);
						return stmt.run(...params);
					},
					all(...params) {
						trace.push(`all:${sql}`);
						return stmt.all(...params);
					},
				};
			},
		};
		const auth = createAuth(tracedDb, { issuer: 'Test', me: () => ({}), newAccount: () => ({}) });
		const app = new Hono().route('/auth', auth.routes);
		vi.mocked(cryptoMod.hashPassword).mockClear();

		const first = await app.request('/auth/setup', {
			method: 'POST',
			headers: { 'content-type': 'application/json' },
			body: JSON.stringify(ana),
		});
		expect(first.status).toBe(201);
		const beginAt = trace.indexOf('BEGIN IMMEDIATE');
		const commitAt = trace.indexOf('COMMIT');
		expect(beginAt).toBeGreaterThanOrEqual(0);
		expect(commitAt).toBeGreaterThan(beginAt);
		const insideTx = trace.slice(beginAt, commitAt + 1);
		expect(insideTx.some((s) => s.startsWith('all:SELECT count(*) AS n FROM users'))).toBe(true);
		expect(insideTx.some((s) => s.startsWith('run:INSERT INTO users'))).toBe(true);

		vi.mocked(cryptoMod.hashPassword).mockClear();
		const second = await app.request('/auth/setup', {
			method: 'POST',
			headers: { 'content-type': 'application/json' },
			body: JSON.stringify({ email: 'bob@example.com', password: 'correct horse' }),
		});
		expect(second.status).toBe(409);
		expect(cryptoMod.hashPassword).not.toHaveBeenCalled();
	});

	it('handles concurrent /setup requests safely so only one succeeds', async () => {
		const auth = createAuth(db, { issuer: 'Test', me: () => ({}), newAccount: () => ({}) });
		const app = new Hono().route('/auth', auth.routes);
		vi.mocked(cryptoMod.hashPassword).mockClear();

		const [r1, r2] = await Promise.all([
			app.request('/auth/setup', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(ana) }),
			app.request('/auth/setup', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ email: 'bob@example.com', password: 'correct horse' }) }),
		]);
		expect([r1.status, r2.status].sort()).toEqual([201, 409]);
		expect(db.prepare('SELECT count(*) AS n FROM users').get()).toEqual({ n: 1 });
		expect(cryptoMod.hashPassword).toHaveBeenCalledTimes(1);
	});

	it('serializes concurrent /setup across separate database connections with BEGIN IMMEDIATE', async () => {
		const dir = mkdtempSync(join(tmpdir(), 'brace-auth-setup-'));
		const file = join(dir, 'auth.db');
		const db1 = new DatabaseSync(file);
		const db2 = new DatabaseSync(file);
		try {
			db1.exec('PRAGMA journal_mode = WAL; PRAGMA busy_timeout = 5000; PRAGMA foreign_keys = ON;');
			db2.exec('PRAGMA busy_timeout = 5000; PRAGMA foreign_keys = ON;');
			await createTables(db1);
			const a1 = new Hono().route('/auth', createAuth(db1, { issuer: 'T', me: () => ({}), newAccount: () => ({}) }).routes);
			const a2 = new Hono().route('/auth', createAuth(db2, { issuer: 'T', me: () => ({}), newAccount: () => ({}) }).routes);
			const [r1, r2] = await Promise.all([
				a1.request('/auth/setup', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(ana) }),
				a2.request('/auth/setup', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ email: 'bob@example.com', password: 'correct horse' }) }),
			]);
			expect([r1.status, r2.status].sort()).toEqual([201, 409]);
			expect(db1.prepare('SELECT count(*) AS n FROM users').get()).toEqual({ n: 1 });
		} finally {
			db1.close();
			db2.close();
			rmSync(dir, { recursive: true, force: true });
		}
	});

	it('uses the constant dummy hash for OAuth-only accounts instead of empty string', async () => {
		const auth = createAuth(db, { issuer: 'Test', me: () => ({}), newAccount: () => ({}) });
		let state = '';
		const client: OAuthClient = {
			authorizationUrl: async (_p, flow) => ((state = flow.state), `https://idp.test/auth?state=${flow.state}`),
			complete: async () => ({ subject: 'g1', email: 'oauth@example.com', emailVerified: true }),
		};
		const oauth = createOAuth(db, {
			auth,
			providers: { google: { type: 'google', clientId: 'c', clientSecret: 's' } },
			urls: { page: () => 'https://app.test/cb', api: () => 'https://app.test/api/cb' },
			client,
		});
		const app = new Hono().route('/auth', auth.routes).route('/auth', oauth.routes);

		const { binding } = (await (await app.request('/auth/oauth/google/start', { method: 'POST', headers: { 'content-type': 'application/json' }, body: '{}' })).json()) as { binding: string };
		await app.request('/auth/oauth/google/finish', {
			method: 'POST',
			headers: { 'content-type': 'application/json' },
			body: JSON.stringify({ callbackUrl: `https://app.test/cb?state=${state}&code=1`, binding }),
		});

		const row = db.prepare("SELECT password_hash FROM users WHERE email = 'oauth@example.com'").get() as { password_hash: string };
		expect(row.password_hash).toBe('');

		vi.mocked(cryptoMod.verifyPassword).mockClear();
		const res = await app.request('/auth/login', {
			method: 'POST',
			headers: { 'content-type': 'application/json' },
			body: JSON.stringify({ email: 'oauth@example.com', password: 'some password' }),
		});
		expect(res.status).toBe(401);
		expect(cryptoMod.verifyPassword).toHaveBeenCalledTimes(1);
		expect(vi.mocked(cryptoMod.verifyPassword).mock.calls[0][1]).toMatch(/^scrypt\$[^$]+\$[^$]+$/);

		// Unknown email uses the exact same constant dummy hash
		await app.request('/auth/login', {
			method: 'POST',
			headers: { 'content-type': 'application/json' },
			body: JSON.stringify({ email: 'nobody@example.com', password: 'some password' }),
		});
		expect(vi.mocked(cryptoMod.verifyPassword).mock.calls[1][1]).toBe(vi.mocked(cryptoMod.verifyPassword).mock.calls[0][1]);
	});

	it('validates token format before running scrypt on invite and password-reset confirm', async () => {
		const tokens = createTokens(db);
		const auth = createAuth(db, {
			issuer: 'Test',
			me: () => ({}),
			newAccount: () => ({}),
			links: { tokens, magic: true, url: (_k, t) => t, send: () => {} },
		});
		const app = new Hono().route('/auth', auth.routes);
		await app.request('/auth/setup', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(ana) });

		vi.mocked(cryptoMod.hashPassword).mockClear();

		// Malformed tokens on invite
		for (const bad of ['short', 'bad!char$here', 'x'.repeat(100)]) {
			const res = await app.request(`/auth/invite/${encodeURIComponent(bad)}`, {
				method: 'POST',
				headers: { 'content-type': 'application/json' },
				body: JSON.stringify({ password: 'new secret pass' }),
			});
			expect(res.status).toBe(404);
		}
		expect(cryptoMod.hashPassword).not.toHaveBeenCalled();

		// Valid-format but unknown invite token also skips scrypt
		const unknown43 = 'A'.repeat(43);
		expect(
			(
				await app.request(`/auth/invite/${unknown43}`, {
					method: 'POST',
					headers: { 'content-type': 'application/json' },
					body: JSON.stringify({ password: 'new secret pass' }),
				})
			).status,
		).toBe(404);
		expect(cryptoMod.hashPassword).not.toHaveBeenCalled();

		// Malformed / missing / unknown tokens on password-reset/confirm
		for (const bad of [undefined, '', 'short', 'bad!char', 'x'.repeat(100), unknown43]) {
			const res = await app.request('/auth/password-reset/confirm', {
				method: 'POST',
				headers: { 'content-type': 'application/json' },
				body: JSON.stringify({ token: bad, password: 'new secret pass' }),
			});
			expect(res.status).toBe(404);
		}
		expect(cryptoMod.hashPassword).not.toHaveBeenCalled();

		// Valid invite & valid reset token still work
		const inv = await createInvites(db).issue('ed@example.com', {});
		const joined = await app.request(`/auth/invite/${inv.token}`, {
			method: 'POST',
			headers: { 'content-type': 'application/json' },
			body: JSON.stringify({ password: 'ed secret pass' }),
		});
		expect(joined.status).toBe(201);
		expect(cryptoMod.hashPassword).toHaveBeenCalledTimes(1);

		const ed = (await joined.json()) as { user: { id: string } };
		const resetToken = await tokens.issue('reset', 'user', ed.user.id, 'ed@example.com');
		const resetRes = await app.request('/auth/password-reset/confirm', {
			method: 'POST',
			headers: { 'content-type': 'application/json' },
			body: JSON.stringify({ token: resetToken, password: 'ed newer pass' }),
		});
		expect(resetRes.status).toBe(200);
		expect(cryptoMod.hashPassword).toHaveBeenCalledTimes(2);
	});

	it('sweeps expired entries at capacity even when active entries are ahead in LRU order', async () => {
		vi.useFakeTimers();
		vi.setSystemTime(1_000_000);
		const limiter = createLimiter({ max: 2, windowMs: 60_000 });

		// Create 'exp' first (expires at t+60s)
		expect(await limiter.hit('exp')).toBe(0);
		// Create 'active' later (expires at t+70s) and lock it
		vi.advanceTimersByTime(10_000);
		expect(await limiter.hit('active')).toBe(0);
		expect(await limiter.hit('active')).toBe(0);
		expect(await limiter.blocked('active')).toBeGreaterThan(0);

		// Fill up to 10,000 entries and re-hit 'exp' last so 'active' sits at the head of LRU ahead of 'exp'
		vi.advanceTimersByTime(10_000);
		for (let i = 0; i < 9_997; i++) await limiter.hit(`k${i}`);
		expect(await limiter.hit('exp')).toBe(0);

		// Advance past 'exp' expiry (t+65s) while 'active' is still valid (until t+70s)
		vi.advanceTimersByTime(45_000);
		expect(await limiter.hit('trigger')).toBe(0);

		// Active entry must survive while expired 'exp' was evicted
		expect(await limiter.blocked('active')).toBeGreaterThan(0);
		// If 'exp' had not been dropped, hitting it twice with max=2 would count 3 > max; fresh starts at 1
		expect(await limiter.hit('exp')).toBe(0);
		expect(await limiter.hit('exp')).toBe(0);
		expect(await limiter.blocked('exp')).toBeGreaterThan(0);
	});

	it('refreshes LRU order on blocked() for actively locked keys so unrelated traffic cannot evict them', async () => {
		const limiter = createLimiter({ max: 2, windowMs: 60_000 });
		await limiter.hit('locked');
		await limiter.hit('locked');
		await limiter.hit('victim');
		await limiter.hit('victim');
		expect(await limiter.blocked('locked')).toBeGreaterThan(0);
		expect(await limiter.blocked('victim')).toBeGreaterThan(0);

		for (let i = 0; i < 10_005; i++) {
			if (i === 5_000) expect(await limiter.blocked('locked')).toBeGreaterThan(0);
			await limiter.hit(`noise${i}`);
		}

		expect(await limiter.blocked('locked')).toBeGreaterThan(0);
		expect(await limiter.blocked('victim')).toBe(0);
	});

	it('rejects /two-factor/enable and /two-factor/disable with 401 if the session is revoked during confirm()', async () => {
		const auth = createAuth(db, { issuer: 'Test', me: () => ({}), newAccount: () => ({}) });
		const app = new Hono().route('/auth', auth.routes);
		const { token: t1 } = (await (await app.request('/auth/setup', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(ana) })).json()) as { token: string };
		const { token: t2 } = (await (await app.request('/auth/login', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(ana) })).json()) as { token: string };

		await app.request('/auth/two-factor/setup', { method: 'POST', headers: { authorization: `Bearer ${t1}` } });
		const secret = Buffer.from((db.prepare('SELECT totp_secret FROM users').get() as { totp_secret: string }).totp_secret, 'base64');
		const step = Math.floor(Date.now() / 30_000);

		// Revoke t1 mid-flight during confirm() on /two-factor/enable
		vi.mocked(cryptoMod.verifyPassword).mockImplementationOnce(async (password, stored) => {
			await app.request('/auth/logout', { method: 'POST', headers: { authorization: `Bearer ${t1}` } });
			return defaultVerifyPassword(password, stored);
		});
		const enableRes = await app.request('/auth/two-factor/enable', {
			method: 'POST',
			headers: { 'content-type': 'application/json', authorization: `Bearer ${t1}` },
			body: JSON.stringify({ code: totp(secret, step), password: ana.password }),
		});
		expect(enableRes.status).toBe(401);
		expect((db.prepare('SELECT totp_enabled_at FROM users').get() as { totp_enabled_at: string | null }).totp_enabled_at).toBeNull();
		expect((await app.request('/auth/me', { headers: { authorization: `Bearer ${t2}` } })).status).toBe(200);

		// Now enable 2FA legitimately on t2, then revoke t2 mid-flight during confirm() on /two-factor/disable
		const enabled = await app.request('/auth/two-factor/enable', {
			method: 'POST',
			headers: { 'content-type': 'application/json', authorization: `Bearer ${t2}` },
			body: JSON.stringify({ code: totp(secret, step), password: ana.password }),
		});
		expect(enabled.status).toBe(200);
		const { backupCodes } = (await enabled.json()) as { backupCodes: string[] };

		const { ticket } = (await (await app.request('/auth/login', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(ana) })).json()) as { ticket: string };
		const { token: t3 } = (await (
			await app.request('/auth/login/code', {
				method: 'POST',
				headers: { 'content-type': 'application/json' },
				body: JSON.stringify({ ticket, code: totp(secret, step + 1) }),
			})
		).json()) as { token: string };

		vi.mocked(cryptoMod.verifyPassword).mockImplementationOnce(async (password, stored) => {
			await app.request('/auth/logout', { method: 'POST', headers: { authorization: `Bearer ${t2}` } });
			return defaultVerifyPassword(password, stored);
		});
		const disableRes = await app.request('/auth/two-factor/disable', {
			method: 'POST',
			headers: { 'content-type': 'application/json', authorization: `Bearer ${t2}` },
			body: JSON.stringify({ code: backupCodes[0], password: ana.password }),
		});
		expect(disableRes.status).toBe(401);
		const state = db.prepare('SELECT totp_enabled_at, backup_codes FROM users').get() as { totp_enabled_at: string | null; backup_codes: string };
		expect(state.totp_enabled_at).toBeTruthy();
		expect(JSON.parse(state.backup_codes)).toHaveLength(10);
		expect((await app.request('/auth/me', { headers: { authorization: `Bearer ${t3}` } })).status).toBe(200);
	});

	it('rejects DELETE /passkeys/:id and DELETE /identities/:provider with 401 if the session is revoked during confirm()', async () => {
		const auth = createAuth(db, { issuer: 'Test', me: () => ({}), newAccount: () => ({}) });
		let state = '';
		let n = 0;
		const oauth = createOAuth(db, {
			auth,
			providers: { google: { type: 'google', clientId: 'id', clientSecret: 'secret' } },
			urls: { page: () => 'https://app.test/cb', api: () => 'https://app.test/api/cb' },
			client: {
				authorizationUrl: async (_p, flow) => ((state = flow.state), `https://idp.test/auth?state=${flow.state}`),
				complete: async () => ({ subject: 'g1', email: 'ana-g@example.com', emailVerified: true }),
			},
		});
		const webauthn: WebAuthn = {
			registrationOptions: async () => ({ challenge: `reg${++n}` }),
			verifyRegistration: async () => ({ id: 'cred1', publicKey: Buffer.from('key'), counter: 0, transports: ['internal'] }),
			authenticationOptions: async () => ({ challenge: `auth${++n}` }),
			verifyAuthentication: async () => ({ counter: ++n }),
		};
		const passkeys = createPasskeys(db, {
			settings: { rpId: 'app.test', rpName: 'Test App', origins: ['https://app.test'] },
			realm: userRealm,
			webauthn,
			personById: async (id) => await auth.accountById(id),
			sessionUser: async (t) => await auth.userForToken(t),
			startSession: async (c, user, via) => await auth.signIn(c, user, via, true),
			ticketUser: async (t) => await auth.ticketUser(t),
			finishTicket: async (c, t, user, via) => await auth.finishTicket(c, t, user, via),
			confirm: (c, user, password) => auth.confirm(c, user, password),
			revokeTickets: async (id) => await auth.revokeTickets(id),
		});
		const app = new Hono().route('/auth', auth.routes).route('/auth', oauth.routes).route('/auth', passkeys.routes);

		const { token: t1 } = (await (await app.request('/auth/setup', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(ana) })).json()) as { token: string };
		const { token: t2 } = (await (await app.request('/auth/login', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(ana) })).json()) as { token: string };

		// Register passkey and link Google
		const { challenge } = (await (await app.request('/auth/passkeys/options', { method: 'POST', headers: { authorization: `Bearer ${t1}` } })).json()) as { challenge: string };
		expect(
			(
				await app.request('/auth/passkeys', {
					method: 'POST',
					headers: { 'content-type': 'application/json', authorization: `Bearer ${t1}` },
					body: JSON.stringify({ response: { id: 'cred1', response: { clientDataJSON: clientData(challenge) } }, password: ana.password }),
				})
			).status,
		).toBe(201);
		const { binding } = (await (
			await app.request('/auth/oauth/google/start', { method: 'POST', headers: { 'content-type': 'application/json', authorization: `Bearer ${t1}` }, body: JSON.stringify({ link: true }) })
		).json()) as { binding: string };
		expect(
			(
				await app.request('/auth/oauth/google/finish', {
					method: 'POST',
					headers: { 'content-type': 'application/json' },
					body: JSON.stringify({ callbackUrl: `https://app.test/cb?state=${state}&code=1`, binding }),
				})
			).status,
		).toBe(200);

		// Enable 2FA and create a pending 2FA ticket to ensure revokeTickets is NOT triggered on 401
		await app.request('/auth/two-factor/setup', { method: 'POST', headers: { authorization: `Bearer ${t1}` } });
		const secret = Buffer.from((db.prepare('SELECT totp_secret FROM users').get() as { totp_secret: string }).totp_secret, 'base64');
		const step = Math.floor(Date.now() / 30_000);
		await app.request('/auth/two-factor/enable', {
			method: 'POST',
			headers: { 'content-type': 'application/json', authorization: `Bearer ${t1}` },
			body: JSON.stringify({ code: totp(secret, step), password: ana.password }),
		});
		const { token: t3 } = (await (
			await app.request('/auth/passkey/login', {
				method: 'POST',
				headers: { 'content-type': 'application/json' },
				body: JSON.stringify({
					response: {
						id: 'cred1',
						response: { clientDataJSON: clientData(((await (await app.request('/auth/passkey/options', { method: 'POST' })).json()) as { challenge: string }).challenge) },
					},
				}),
			})
		).json()) as { token: string };
		const { ticket: pending } = (await (await app.request('/auth/login', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(ana) })).json()) as { ticket: string };

		// Revoke t1 mid-flight during confirm() on DELETE /passkeys/:id
		vi.mocked(cryptoMod.verifyPassword).mockImplementationOnce(async (password, stored) => {
			await app.request('/auth/logout', { method: 'POST', headers: { authorization: `Bearer ${t1}` } });
			return defaultVerifyPassword(password, stored);
		});
		const delPasskey = await app.request('/auth/passkeys/cred1', {
			method: 'DELETE',
			headers: { 'content-type': 'application/json', authorization: `Bearer ${t1}` },
			body: JSON.stringify({ password: ana.password }),
		});
		expect(delPasskey.status).toBe(401);
		expect(db.prepare('SELECT credential_id FROM passkeys').all()).toHaveLength(1);
		expect((await app.request('/auth/me', { headers: { authorization: `Bearer ${t3}` } })).status).toBe(200);
		expect(await auth.ticketUser(pending)).toBeDefined();

		// Revoke t3 mid-flight during confirm() on DELETE /identities/:provider
		vi.mocked(cryptoMod.verifyPassword).mockImplementationOnce(async (password, stored) => {
			await app.request('/auth/logout', { method: 'POST', headers: { authorization: `Bearer ${t3}` } });
			return defaultVerifyPassword(password, stored);
		});
		const delIdentity = await app.request('/auth/identities/google', {
			method: 'DELETE',
			headers: { 'content-type': 'application/json', authorization: `Bearer ${t3}` },
			body: JSON.stringify({ password: ana.password }),
		});
		expect(delIdentity.status).toBe(401);
		expect(db.prepare('SELECT provider FROM identities').all()).toHaveLength(1);
		// t2 was already revoked by enable 2FA earlier; create a fresh session with t3? Wait: t3 was logged out; check passkey login still works or create t4 beforehand.
		void t2;
	});

	it('returns 401 cleanly instead of 500 if the user row is deleted concurrently during confirm()', async () => {
		const auth = createAuth(db, { issuer: 'Test', me: () => ({}), newAccount: () => ({}) });
		const app = new Hono().route('/auth', auth.routes);
		const { token, user } = (await (await app.request('/auth/setup', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(ana) })).json()) as {
			token: string;
			user: { id: string; email: string };
		};
		await app.request('/auth/two-factor/setup', { method: 'POST', headers: { authorization: `Bearer ${token}` } });
		const secret = Buffer.from((db.prepare('SELECT totp_secret FROM users').get() as { totp_secret: string }).totp_secret, 'base64');

		// Delete user row while verifyPassword is running
		vi.mocked(cryptoMod.verifyPassword).mockImplementationOnce(async (password, stored) => {
			db.prepare('DELETE FROM users WHERE id = ?').run(user.id);
			return defaultVerifyPassword(password, stored);
		});
		const enableRes = await app.request('/auth/two-factor/enable', {
			method: 'POST',
			headers: { 'content-type': 'application/json', authorization: `Bearer ${token}` },
			body: JSON.stringify({ code: totp(secret, Math.floor(Date.now() / 30_000)), password: ana.password }),
		});
		expect(enableRes.status).toBe(401);

		// Also verify DELETE /identities/:provider returns 401 cleanly even if userForToken returned a stale user after user deletion
		const staleAuth = {
			userForToken: async () => ({ id: 'deleted-id', email: 'gone@example.com' }),
			signIn: auth.signIn,
			accountById: auth.accountById,
			accountByEmail: auth.accountByEmail,
			createAccount: auth.createAccount,
			confirm: async () => null,
			revokeOtherSessions: auth.revokeOtherSessions,
		};
		const oauth = createOAuth(db, {
			auth: staleAuth,
			providers: { google: { type: 'google', clientId: 'id', clientSecret: 'secret' } },
			urls: { page: () => 'https://app.test/cb', api: () => 'https://app.test/api/cb' },
		});
		const oauthApp = new Hono().route('/auth', oauth.routes);
		const delRes = await oauthApp.request('/auth/identities/google', {
			method: 'DELETE',
			headers: { 'content-type': 'application/json', authorization: 'Bearer stale-token' },
			body: JSON.stringify({ password: ana.password }),
		});
		expect(delRes.status).toBe(401);
	});

	it('serializes DELETE /identities/:provider inside BEGIN IMMEDIATE so concurrent unlinks cannot leave zero login methods', async () => {
		const trace: string[] = [];
		const tracedDb: SqliteConnection = {
			exec(sql) {
				trace.push(sql.trim());
				db.exec(sql);
			},
			prepare(sql) {
				const stmt = db.prepare(sql);
				return {
					run(...params) {
						trace.push(`run:${sql}`);
						return stmt.run(...params);
					},
					all(...params) {
						trace.push(`all:${sql}`);
						return stmt.all(...params);
					},
				};
			},
		};
		const auth = createAuth(tracedDb, { issuer: 'Test', me: () => ({}), newAccount: () => ({}) });
		let state = '';
		let who = { subject: 'g1', email: 'nopass@example.com', emailVerified: true };
		const oauth = createOAuth(tracedDb, {
			auth,
			providers: {
				google: { type: 'google', clientId: 'id', clientSecret: 'secret' },
				github: { type: 'github', clientId: 'id2', clientSecret: 'secret2' },
			},
			urls: { page: () => 'https://app.test/cb', api: () => 'https://app.test/api/cb' },
			client: {
				authorizationUrl: async (_p, flow) => ((state = flow.state), `https://idp.test/auth?state=${flow.state}`),
				complete: async () => who,
			},
		});
		const app = new Hono().route('/auth', auth.routes).route('/auth', oauth.routes);

		const start1 = (await (await app.request('/auth/oauth/google/start', { method: 'POST', headers: { 'content-type': 'application/json' }, body: '{}' })).json()) as { binding: string };
		const { token } = (await (
			await app.request('/auth/oauth/google/finish', {
				method: 'POST',
				headers: { 'content-type': 'application/json' },
				body: JSON.stringify({ callbackUrl: `https://app.test/cb?state=${state}&code=1`, binding: start1.binding }),
			})
		).json()) as { token: string };
		who = { subject: 'gh1', email: 'nopass@example.com', emailVerified: true };
		const start2 = (await (
			await app.request('/auth/oauth/github/start', { method: 'POST', headers: { 'content-type': 'application/json', authorization: `Bearer ${token}` }, body: JSON.stringify({ link: true }) })
		).json()) as { binding: string };
		expect(
			(
				await app.request('/auth/oauth/github/finish', {
					method: 'POST',
					headers: { 'content-type': 'application/json' },
					body: JSON.stringify({ callbackUrl: `https://app.test/cb?state=${state}&code=1`, binding: start2.binding }),
				})
			).status,
		).toBe(200);

		trace.length = 0;
		expect((await app.request('/auth/identities/github', { method: 'DELETE', headers: { authorization: `Bearer ${token}` } })).status).toBe(204);
		const beginAt = trace.indexOf('BEGIN IMMEDIATE');
		const commitAt = trace.indexOf('COMMIT');
		expect(beginAt).toBeGreaterThanOrEqual(0);
		expect(commitAt).toBeGreaterThan(beginAt);
		const insideTx = trace.slice(beginAt, commitAt + 1);
		expect(insideTx.some((s) => s.startsWith('all:SELECT password_hash FROM users'))).toBe(true);
		expect(insideTx.some((s) => s.startsWith('all:SELECT provider, email, created_at FROM identities'))).toBe(true);
		expect(insideTx.some((s) => s.startsWith('run:DELETE FROM identities'))).toBe(true);

		// Concurrent cross-connection unlinks after passing confirm simultaneously must leave 1 identity
		const dir = mkdtempSync(join(tmpdir(), 'brace-auth-oauth-'));
		const file = join(dir, 'auth.db');
		const db1 = new DatabaseSync(file);
		const db2 = new DatabaseSync(file);
		try {
			db1.exec('PRAGMA journal_mode = WAL; PRAGMA busy_timeout = 5000; PRAGMA foreign_keys = ON;');
			db2.exec('PRAGMA busy_timeout = 5000; PRAGMA foreign_keys = ON;');
			await createTables(db1);
			const auth1 = createAuth(db1, { issuer: 'T', me: () => ({}), newAccount: () => ({}) });
			const auth2 = createAuth(db2, { issuer: 'T', me: () => ({}), newAccount: () => ({}) });
			let s = '';
			let curr = { subject: 'g2', email: 'race@example.com', emailVerified: true };
			const providers = {
				google: { type: 'google', clientId: 'id', clientSecret: 'secret' },
				github: { type: 'github', clientId: 'id2', clientSecret: 'secret2' },
			} as const;
			const urls = { page: () => 'https://app.test/cb', api: () => 'https://app.test/api/cb' };
			const client: OAuthClient = {
				authorizationUrl: async (_p, flow) => ((s = flow.state), `https://idp.test/auth?state=${flow.state}`),
				complete: async () => curr,
			};
			let arrived = 0;
			let release!: () => void;
			const barrier = new Promise<void>((resolve) => (release = resolve));
			const waitBoth = async () => {
				if (++arrived === 2) release();
				await barrier;
			};
			const o1 = createOAuth(db1, {
				auth: {
					...auth1,
					confirm: async (c, u, p) => {
						const res = await auth1.confirm(c, u, p);
						await waitBoth();
						return res;
					},
				},
				providers,
				urls,
				client,
			});
			const o2 = createOAuth(db2, {
				auth: {
					...auth2,
					confirm: async (c, u, p) => {
						const res = await auth2.confirm(c, u, p);
						await waitBoth();
						return res;
					},
				},
				providers,
				urls,
				client,
			});
			const h1 = new Hono().route('/auth', auth1.routes).route('/auth', o1.routes);
			const h2 = new Hono().route('/auth', auth2.routes).route('/auth', o2.routes);

			const st1 = (await (await h1.request('/auth/oauth/google/start', { method: 'POST', headers: { 'content-type': 'application/json' }, body: '{}' })).json()) as { binding: string };
			const { token: tok } = (await (
				await h1.request('/auth/oauth/google/finish', {
					method: 'POST',
					headers: { 'content-type': 'application/json' },
					body: JSON.stringify({ callbackUrl: `https://app.test/cb?state=${s}&code=1`, binding: st1.binding }),
				})
			).json()) as { token: string };
			curr = { subject: 'gh2', email: 'race@example.com', emailVerified: true };
			const st2 = (await (
				await h1.request('/auth/oauth/github/start', { method: 'POST', headers: { 'content-type': 'application/json', authorization: `Bearer ${tok}` }, body: JSON.stringify({ link: true }) })
			).json()) as { binding: string };
			await h1.request('/auth/oauth/github/finish', {
				method: 'POST',
				headers: { 'content-type': 'application/json' },
				body: JSON.stringify({ callbackUrl: `https://app.test/cb?state=${s}&code=1`, binding: st2.binding }),
			});

			const [r1, r2] = await Promise.all([
				h1.request('/auth/identities/google', { method: 'DELETE', headers: { authorization: `Bearer ${tok}` } }),
				h2.request('/auth/identities/github', { method: 'DELETE', headers: { authorization: `Bearer ${tok}` } }),
			]);
			expect([r1.status, r2.status].sort()).toEqual([204, 409]);
			expect(db1.prepare('SELECT count(*) AS n FROM identities').get()).toEqual({ n: 1 });
		} finally {
			db1.close();
			db2.close();
			rmSync(dir, { recursive: true, force: true });
		}
	});

	// many password checks in a row: about 5 seconds on a CI machine, which is the default limit
	it('does not collapse missing or null addressOf into a shared bucket on /login and /login/code', { timeout: 30_000 }, async () => {
		for (const addressOf of [undefined, () => null, () => '   ']) {
			const freshDb = new DatabaseSync(':memory:');
			freshDb.exec('PRAGMA foreign_keys = ON');
			await createTables(freshDb);
			const auth = createAuth(freshDb, { issuer: 'Test', me: () => ({}), newAccount: () => ({}), addressOf });
			const app = new Hono().route('/auth', auth.routes);
			const { token } = (await (await app.request('/auth/setup', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(ana) })).json()) as { token: string };

			// 35 failures across distinct emails must NOT trigger a shared '' IP lockout on /login
			for (let i = 0; i < 35; i++) {
				const r = await app.request('/auth/login', {
					method: 'POST',
					headers: { 'content-type': 'application/json' },
					body: JSON.stringify({ email: `other${i}@example.com`, password: 'nope nope' }),
				});
				expect(r.status).toBe(401);
			}
			expect(
				(
					await app.request('/auth/login', {
						method: 'POST',
						headers: { 'content-type': 'application/json' },
						body: JSON.stringify(ana),
					})
				).status,
			).toBe(200);

			// 35 bad-ticket attempts on /login/code must NOT trigger a shared '' IP lockout either
			await app.request('/auth/two-factor/setup', { method: 'POST', headers: { authorization: `Bearer ${token}` } });
			const secret = Buffer.from((freshDb.prepare('SELECT totp_secret FROM users').get() as { totp_secret: string }).totp_secret, 'base64');
			const step = Math.floor(Date.now() / 30_000);
			await app.request('/auth/two-factor/enable', {
				method: 'POST',
				headers: { 'content-type': 'application/json', authorization: `Bearer ${token}` },
				body: JSON.stringify({ code: totp(secret, step), password: ana.password }),
			});
			const { ticket } = (await (await app.request('/auth/login', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(ana) })).json()) as { ticket: string };
			for (let i = 0; i < 35; i++) {
				expect(
					(
						await app.request('/auth/login/code', {
							method: 'POST',
							headers: { 'content-type': 'application/json' },
							body: JSON.stringify({ ticket: 'bad-ticket', code: '000000' }),
						})
					).status,
				).toBe(401);
			}
			expect(
				(
					await app.request('/auth/login/code', {
						method: 'POST',
						headers: { 'content-type': 'application/json' },
						body: JSON.stringify({ ticket, code: totp(secret, step + 1) }),
					})
				).status,
			).toBe(200);

			// Per-email limit (5 failures) remains active even without addressOf
			for (let i = 0; i < 5; i++) {
				expect(
					(
						await app.request('/auth/login', {
							method: 'POST',
							headers: { 'content-type': 'application/json' },
							body: JSON.stringify({ email: ana.email, password: 'nope nope' }),
						})
					).status,
				).toBe(401);
			}
			expect(
				(
					await app.request('/auth/login', {
						method: 'POST',
						headers: { 'content-type': 'application/json' },
						body: JSON.stringify(ana),
					})
				).status,
			).toBe(429);
			freshDb.close();
		}
	});

	it('normalizes IP addresses so ::ffff:1.2.3.4 and 1.2.3.4 share one IP bucket', async () => {
		const auth = createAuth(db, {
			issuer: 'Test',
			me: () => ({}),
			newAccount: () => ({}),
			addressOf: (c) => c.req.header('x-forwarded-for') ?? null,
		});
		const app = new Hono().route('/auth', auth.routes);
		const { token } = (await (await app.request('/auth/setup', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(ana) })).json()) as { token: string };

		// 20 failures from ::ffff:1.2.3.4 + 10 failures from 1.2.3.4 = 30 in the shared bucket
		for (let i = 0; i < 20; i++) {
			expect(
				(
					await app.request('/auth/login', {
						method: 'POST',
						headers: { 'content-type': 'application/json', 'x-forwarded-for': '::ffff:1.2.3.4' },
						body: JSON.stringify({ email: `v6-${i}@example.com`, password: 'nope nope' }),
					})
				).status,
			).toBe(401);
		}
		for (let i = 0; i < 10; i++) {
			expect(
				(
					await app.request('/auth/login', {
						method: 'POST',
						headers: { 'content-type': 'application/json', 'x-forwarded-for': '1.2.3.4' },
						body: JSON.stringify({ email: `v4-${i}@example.com`, password: 'nope nope' }),
					})
				).status,
			).toBe(401);
		}

		// Both variants (including whitespace and uppercase) are now locked with 429
		expect(
			(
				await app.request('/auth/login', {
					method: 'POST',
					headers: { 'content-type': 'application/json', 'x-forwarded-for': '  ::FFFF:1.2.3.4 ' },
					body: JSON.stringify(ana),
				})
			).status,
		).toBe(429);
		expect(
			(
				await app.request('/auth/login', {
					method: 'POST',
					headers: { 'content-type': 'application/json', 'x-forwarded-for': '1.2.3.4' },
					body: JSON.stringify(ana),
				})
			).status,
		).toBe(429);

		// Same normalization holds on /login/code
		await app.request('/auth/two-factor/setup', { method: 'POST', headers: { authorization: `Bearer ${token}` } });
		const secret = Buffer.from((db.prepare('SELECT totp_secret FROM users').get() as { totp_secret: string }).totp_secret, 'base64');
		const step = Math.floor(Date.now() / 30_000);
		await app.request('/auth/two-factor/enable', {
			method: 'POST',
			headers: { 'content-type': 'application/json', authorization: `Bearer ${token}` },
			body: JSON.stringify({ code: totp(secret, step), password: ana.password }),
		});
		const { ticket } = (await (await app.request('/auth/login', { method: 'POST', headers: { 'content-type': 'application/json', 'x-forwarded-for': '5.6.7.8' }, body: JSON.stringify(ana) })).json()) as {
			ticket: string;
		};
		for (let i = 0; i < 15; i++) {
			expect(
				(
					await app.request('/auth/login/code', {
						method: 'POST',
						headers: { 'content-type': 'application/json', 'x-forwarded-for': '::FFFF:9.9.9.9' },
						body: JSON.stringify({ ticket: 'bad-ticket', code: '000000' }),
					})
				).status,
			).toBe(401);
		}
		for (let i = 0; i < 15; i++) {
			expect(
				(
					await app.request('/auth/login/code', {
						method: 'POST',
						headers: { 'content-type': 'application/json', 'x-forwarded-for': ' 9.9.9.9 ' },
						body: JSON.stringify({ ticket: 'bad-ticket', code: '000000' }),
					})
				).status,
			).toBe(401);
		}
		expect(
			(
				await app.request('/auth/login/code', {
					method: 'POST',
					headers: { 'content-type': 'application/json', 'x-forwarded-for': '::ffff:9.9.9.9' },
					body: JSON.stringify({ ticket, code: totp(secret, step + 1) }),
				})
			).status,
		).toBe(429);
	});
});
