// The same flows on every database the library runs on. SQLite and Postgres (PGlite) run everywhere; a Postgres server
// and MySQL run when POSTGRES_URL and MYSQL_URL name one, as in CI.
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { createClient } from '@libsql/client';
import { PGlite } from '@electric-sql/pglite';
import BetterSqlite from 'better-sqlite3';
import { drizzle as drizzleBetterSqlite } from 'drizzle-orm/better-sqlite3';
import { drizzle as drizzleLibsql } from 'drizzle-orm/libsql';
import { drizzle as drizzleMysql } from 'drizzle-orm/mysql2';
import { getTableConfig as mysqlConfig } from 'drizzle-orm/mysql-core';
import { getTableConfig as pgConfig } from 'drizzle-orm/pg-core';
import { drizzle as drizzlePg } from 'drizzle-orm/node-postgres';
import { drizzle as drizzlePglite } from 'drizzle-orm/pglite';
import { getTableConfig as sqliteConfig, text as sqliteText } from 'drizzle-orm/sqlite-core';
import { Hono } from 'hono';
import mysql from 'mysql2/promise';
import pg from 'pg';
import { afterAll, beforeAll, beforeEach, describe, expect, it, vi } from 'vitest';
import { fromDrizzle } from '../src/drizzle.ts';
import { authTables as mysqlTables } from '../src/drizzle/mysql.ts';
import { authTables as pgTables } from '../src/drizzle/pg.ts';
import { authTables as sqliteTables } from '../src/drizzle/sqlite.ts';
import { createAuth, createOAuth, createPasskeys, type Auth } from '../src/hono.ts';
import {
	columnType,
	createInvites,
	createTables,
	createTickets,
	createTokens,
	databaseLimits,
	missingColumns,
	tables,
	tableStatements,
	totp,
	upgradeTables,
	userRealm,
	type Database,
	type Db,
	type Dialect,
	type OAuthClient,
	type WebAuthn,
} from '../src/index.ts';

type User = { id: string; email: string; role: string };
type Backend = { name: string; open(): Promise<{ db: Database; close(): Promise<void> | void }> };

const backends: Backend[] = [
	{ name: 'node:sqlite', open: async () => ({ db: new DatabaseSync(':memory:'), close() {} }) },
	{
		name: 'better-sqlite3',
		open: async () => {
			const db = new BetterSqlite(':memory:');
			return { db, close: () => void db.close() };
		},
	},
	{
		name: 'Drizzle on better-sqlite3',
		open: async () => {
			const client = new BetterSqlite(':memory:');
			return { db: fromDrizzle(drizzleBetterSqlite({ client })), close: () => void client.close() };
		},
	},
	{
		// an asynchronous SQLite driver, as Turso's is
		name: 'Drizzle on libSQL',
		open: async () => {
			const dir = mkdtempSync(join(tmpdir(), 'brace-auth-libsql-'));
			const client = createClient({ url: `file:${join(dir, 'auth.db').replaceAll('\\', '/')}` });
			return {
				db: fromDrizzle(drizzleLibsql({ client })),
				close() {
					client.close();
					// Windows may hold the file a moment longer; a folder left in the temp directory harms nothing
					try {
						rmSync(dir, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
					} catch {}
				},
			};
		},
	},
	{
		name: 'Drizzle on Postgres (PGlite)',
		open: async () => {
			const client = new PGlite();
			return { db: fromDrizzle(drizzlePglite({ client })), close: () => client.close() };
		},
	},
];

// a database of its own for each run, so runs do not see each other
const scratch = () => `brace_auth_${Date.now()}_${Math.floor(Math.random() * 1e6)}`;
const urlWith = (url: string, database: string) => Object.assign(new URL(url), { pathname: `/${database}` }).href;

if (process.env.POSTGRES_URL) {
	backends.push({
		name: 'Drizzle on Postgres (node-postgres)',
		open: async () => {
			const name = scratch();
			const admin = new pg.Pool({ connectionString: process.env.POSTGRES_URL });
			await admin.query(`CREATE DATABASE ${name}`);
			const pool = new pg.Pool({ connectionString: urlWith(process.env.POSTGRES_URL!, name) });
			return {
				db: fromDrizzle(drizzlePg({ client: pool })),
				async close() {
					await pool.end();
					await admin.query(`DROP DATABASE ${name}`);
					await admin.end();
				},
			};
		},
	});
}

if (process.env.MYSQL_URL) {
	backends.push({
		name: 'Drizzle on MySQL',
		open: async () => {
			const name = scratch();
			const admin = mysql.createPool(process.env.MYSQL_URL!);
			await admin.query(`CREATE DATABASE ${name}`);
			const pool = mysql.createPool(urlWith(process.env.MYSQL_URL!, name));
			return {
				db: fromDrizzle(drizzleMysql({ client: pool })),
				async close() {
					await pool.end();
					await admin.query(`DROP DATABASE ${name}`);
					await admin.end();
				},
			};
		},
	});
}

// a database server in a container answers slowly, more so on a busy machine
vi.setConfig({ testTimeout: 30_000, hookTimeout: 60_000 });

const ana = { email: 'ana@example.com', password: 'correct horse' };
const ben = { email: 'ben@example.com', password: 'battery staple' };
const tokenIn = (text: string) => /token=([A-Za-z0-9_-]{43})/.exec(text)![1];
const clientData = (challenge: string) => Buffer.from(JSON.stringify({ challenge })).toString('base64url');

describe.each(backends)('$name', ({ open }) => {
	let db: Database;
	let store: Db;
	let close: () => Promise<void> | void;
	let sent: { to: string; subject: string; text: string }[];
	let auth: Auth<User>;
	let app: Hono;

	const call = (method: string, path: string, body?: unknown, token?: string, target: Hono = app) =>
		target.request(`/auth${path}`, {
			method,
			headers: { ...(body === undefined ? {} : { 'content-type': 'application/json' }), ...(token ? { authorization: `Bearer ${token}` } : {}) },
			body: body === undefined ? undefined : JSON.stringify(body),
		});
	const json = async <T = any>(response: Response | Promise<Response>) => (await (await response).json()) as T;
	const setUp = () => json<{ token: string; user: User }>(call('POST', '/setup', ana));

	const build = (options: Partial<Parameters<typeof createAuth<User>>[1]> = {}) => {
		const made = createAuth<User>(db, {
			issuer: 'Test App',
			columns: ['role'],
			me: () => ({}),
			newAccount: (how) => ({ role: how.via === 'setup' ? 'admin' : 'member' }),
			links: { tokens: createTokens(db), magic: true, codes: true, url: (kind, token) => `https://app.test/${kind}?token=${token}`, send: (to, subject, text) => sent.push({ to, subject, text }) },
			limits: databaseLimits(db),
			signUp: true,
			changeEmail: true,
			apiKeys: true,
			mayDeleteAccount: () => true,
			...options,
		});
		return { auth: made, app: new Hono().route('/auth', made.routes) };
	};

	beforeAll(async () => {
		({ db, close } = await open());
		store = 'dialect' in db ? db : (await import('../src/index.ts')).sqlite(db);
		await createTables(db);
		// safe to run again, and an upgrade of tables that are up to date changes nothing
		await createTables(db);
		await upgradeTables(db);
		await store.run("ALTER TABLE users ADD COLUMN role VARCHAR(20) NOT NULL DEFAULT 'member'", []);
	}, 60_000);

	afterAll(async () => {
		await close?.();
	});

	beforeEach(async () => {
		for (const table of [...tables].reverse()) await store.run(`DELETE FROM ${table.name}`, []);
		sent = [];
		({ auth, app } = build());
		await auth.ready;
	});

	it('keeps statements waiting for a transaction, and transactions for each other', async () => {
		const limit = databaseLimits(db)('test.gate', { max: 1000, windowMs: 60_000 });
		const work = Array.from({ length: 40 }, (_, i) => [
			store.transaction(async () => {
				await store.run('INSERT INTO auth_limits (id, hits, reset_at) VALUES (?, ?, ?)', [`gate:${i}`, 1, Date.now() + 3_600_000]);
				await store.all('SELECT id FROM auth_limits WHERE id = ?', [`gate:${i}`]);
			}),
			Promise.resolve(limit.hit('someone')),
		]).flat();
		expect((await Promise.allSettled(work)).filter((one) => one.status === 'rejected')).toEqual([]);
		expect(await store.all("SELECT id FROM auth_limits WHERE id LIKE 'gate:%'", [])).toHaveLength(40);
	}, 60_000);

	it('answers a NUL in what is sent as nobody, not as a failure of the database', async () => {
		await setUp();
		expect((await call('POST', '/login', { email: 'a\u0000b@example.com', password: 'whatever it is' })).status).toBe(401);
		expect((await call('POST', '/email-code/confirm', { email: 'a\u0000b@example.com', code: '123456' })).status).toBe(401);
	});

	it('holds a passkey counter above what 32 signed bits hold', async () => {
		const { user } = await setUp();
		await store.run('INSERT INTO passkeys (credential_id, user_id, public_key, counter, name, created_at) VALUES (?, ?, ?, ?, ?, ?)', ['cred', user.id, new Uint8Array([1]), 3_000_000_000, 'Key', 'now']);
		const [row] = await store.all('SELECT counter FROM passkeys WHERE credential_id = ?', ['cred']);
		expect(Number(row.counter)).toBe(3_000_000_000);
	});

	it('has every table and column, and says which are missing', async () => {
		expect(await missingColumns(db)).toEqual([]);
		await store.run('ALTER TABLE auth_tickets DROP COLUMN email', []);
		expect(await missingColumns(db)).toEqual(['auth_tickets.email']);
		await expect(build().auth.ready).rejects.toThrow(/auth_tickets\.email/);
		await upgradeTables(db);
		expect(await missingColumns(db)).toEqual([]);
		// changing a table takes seconds on a MySQL server in a container
	}, 60_000);

	it('sets up, logs in, and locks the email after five wrong passwords', async () => {
		const first = await setUp();
		expect(first.user).toMatchObject({ email: ana.email, role: 'admin' });
		expect((await call('POST', '/setup', ben)).status).toBe(409);
		expect((await json(call('GET', '/me', undefined, first.token))).user.email).toBe(ana.email);
		expect((await call('POST', '/login', ana)).status).toBe(200);
		for (let i = 0; i < 5; i++) expect((await call('POST', '/login', { ...ana, password: 'nope nope' })).status).toBe(401);
		const locked = await call('POST', '/login', ana);
		expect(locked.status).toBe(429);
		expect(Number(locked.headers.get('retry-after'))).toBeGreaterThan(0);
		// another process that shares the database sees the same lock
		expect((await call('POST', '/login', ana, undefined, build().app)).status).toBe(429);
	});

	it('takes an email letter for letter: one with an accent is another address', async () => {
		await setUp();
		for (const email of ['\u00e1na@example.com', 'ANA@example.com', 'ana@example.com\u0301']) {
			expect(await auth.accountByEmail(email), email).toBeUndefined();
		}
		expect((await call('POST', '/login', { ...ana, email: '\u00e1na@example.com' })).status).toBe(401);
		expect((await auth.createAccount('\u00e1na@example.com', '', { via: 'signup' }))?.account.email).toBe('\u00e1na@example.com');
	});

	it('lets only one of several setups at once make the first account', async () => {
		const people = Array.from({ length: 4 }, (_, i) => ({ email: `first${i}@example.com`, password: 'correct horse' }));
		const others = [app, build().app, build().app, build().app];
		const answers = await Promise.all(people.map((person, i) => call('POST', '/setup', person, undefined, others[i])));
		expect(answers.map((r) => r.status).sort()).toEqual([201, 409, 409, 409]);
		expect(Number((await store.all('SELECT count(*) AS n FROM users', []))[0].n)).toBe(1);
	});

	it('counts tries made at once before any of them is checked', async () => {
		await setUp();
		const tries = await Promise.all(Array.from({ length: 12 }, () => call('POST', '/login', { ...ana, password: 'nope nope' })));
		const statuses = tries.map((r) => r.status);
		expect(statuses.filter((s) => s === 401)).toHaveLength(5);
		expect(statuses.filter((s) => s === 429)).toHaveLength(7);
	});

	it('does two-factor login with a ticket any process can finish', async () => {
		const { token } = await setUp();
		const setup = await json<{ secret: string }>(call('POST', '/two-factor/setup', undefined, token));
		const secret = Buffer.from(setup.secret.replace(/=+$/, ''), 'base64');
		const key = (await store.all('SELECT totp_secret FROM users', []))[0].totp_secret as string;
		const bytes = Buffer.from(key, 'base64');
		void secret;
		const step = Math.floor(Date.now() / 30_000);
		const enabled = await call('POST', '/two-factor/enable', { code: totp(bytes, step), password: ana.password }, token);
		expect(enabled.status).toBe(200);
		const { backupCodes } = (await enabled.json()) as { backupCodes: string[] };
		expect(backupCodes).toHaveLength(10);

		const password = await json<{ twoFactor: boolean; ticket: string }>(call('POST', '/login', ana));
		expect(password.twoFactor).toBe(true);
		// the code step reaches another process: the ticket is in the database
		const elsewhere = build().app;
		// the code of the step that turned it on was used, so the next one
		expect((await call('POST', '/login/code', { ticket: password.ticket, code: totp(bytes, step) }, undefined, elsewhere)).status).toBe(401);
		const done = await call('POST', '/login/code', { ticket: password.ticket, code: totp(bytes, step + 1) }, undefined, elsewhere);
		expect(done.status).toBe(200);
		// the ticket is used up
		expect((await call('POST', '/login/code', { ticket: password.ticket, code: backupCodes[0] }, undefined, elsewhere)).status).toBe(401);

		// a backup code works once, even when two answers come at once
		const again = await json<{ ticket: string }>(call('POST', '/login', ana));
		const twice = await Promise.all([call('POST', '/login/code', { ticket: again.ticket, code: backupCodes[1] }), call('POST', '/login/code', { ticket: again.ticket, code: backupCodes[1] })]);
		expect(twice.map((r) => r.status).sort()).toEqual([200, 401]);
	});

	it('lists and ends sessions, changes the password and the email', async () => {
		const first = await setUp();
		const second = await json<{ token: string }>(call('POST', '/login', ana));
		const list = await json<any[]>(call('GET', '/sessions', undefined, second.token));
		expect(list).toHaveLength(2);
		expect(list.filter((s) => s.current)).toHaveLength(1);
		expect((await call('DELETE', '/sessions', undefined, second.token)).status).toBe(204);
		expect((await call('GET', '/me', undefined, first.token)).status).toBe(401);

		expect((await call('POST', '/password', { password: ana.password, newPassword: 'another horse' }, second.token)).status).toBe(204);
		expect((await call('POST', '/login', { ...ana, password: 'another horse' })).status).toBe(200);

		expect((await call('POST', '/email', { email: 'ana@new.example', password: 'another horse' }, second.token)).status).toBe(202);
		const confirmed = await call('POST', '/email/confirm', { token: tokenIn(sent.at(-1)!.text) });
		expect(confirmed.status).toBe(200);
		expect((await auth.accountByEmail('ana@new.example'))?.id).toBe(first.user.id);
		expect(sent.at(-1)).toMatchObject({ to: ana.email, subject: 'Your email address was changed' });
	});

	it('invites a user, and uses an invite once when two accept it at once', async () => {
		await setUp();
		const invites = createInvites(db);
		const { token } = await invites.issue(ben.email, { role: 'editor' });
		expect((await json(call('GET', `/invite/${token}`))).email).toBe(ben.email);
		const both = await Promise.all([call('POST', `/invite/${token}`, { password: ben.password }), call('POST', `/invite/${token}`, { password: ben.password })]);
		expect(both.map((r) => r.status).sort()).toEqual([201, 404]);
		expect((await invites.list()).length).toBe(0);
		expect((await call('POST', '/login', ben)).status).toBe(200);
	});

	it('resets a password by link, signs in by link and by code', async () => {
		await setUp();
		expect((await call('POST', '/password-reset', { email: ana.email })).status).toBe(202);
		const reset = tokenIn(sent.at(-1)!.text);
		const both = await Promise.all([
			call('POST', '/password-reset/confirm', { token: reset, password: 'a new password' }),
			call('POST', '/password-reset/confirm', { token: reset, password: 'a new password' }),
		]);
		expect(both.map((r) => r.status).sort()).toEqual([200, 404]);
		expect((await call('POST', '/login', { ...ana, password: 'a new password' })).status).toBe(200);

		await call('POST', '/magic-link', { email: ana.email });
		const link = tokenIn(sent.at(-1)!.text);
		expect((await call('POST', '/magic-link/confirm', { token: link })).status).toBe(200);
		expect((await call('POST', '/magic-link/confirm', { token: link })).status).toBe(404);

		await call('POST', '/email-code', { email: ana.email });
		const code = /code is (\d{6})/.exec(sent.at(-1)!.text)![1];
		expect((await call('POST', '/email-code/confirm', { email: ana.email, code: code === '000000' ? '000001' : '000000' })).status).toBe(401);
		expect((await call('POST', '/email-code/confirm', { email: ana.email, code })).status).toBe(200);
	});

	it('signs up with a confirmed address, and refuses the same address twice', async () => {
		await setUp();
		expect((await call('POST', '/signup', ben)).status).toBe(202);
		const token = tokenIn(sent.at(-1)!.text);
		expect((await call('POST', '/signup/confirm', { token, password: 'not the one' })).status).toBe(401);
		const made = await call('POST', '/signup/confirm', { token, password: ben.password });
		expect(made.status).toBe(201);
		expect(((await made.json()) as { user: User }).user.role).toBe('member');

		// without verification, two at once for one address: one account
		const open = build({ signUp: { verify: false } }).app;
		const cara = { email: 'cara@example.com', password: 'correct horse' };
		const both = await Promise.all([call('POST', '/signup', cara, undefined, open), call('POST', '/signup', cara, undefined, open)]);
		expect(both.map((r) => r.status).sort()).toEqual([201, 409]);
	});

	it('makes, checks and takes back API keys', async () => {
		const { token, user } = await setUp();
		const made = await json<{ key: string; id: string }>(call('POST', '/api-keys', { name: 'ci', password: ana.password }, token));
		expect((await auth.userForApiKey(made.key))?.user.id).toBe(user.id);
		expect(await json<any[]>(call('GET', '/api-keys', undefined, token))).toHaveLength(1);
		expect((await call('DELETE', `/api-keys/${made.id}`, undefined, token)).status).toBe(204);
		expect(await auth.userForApiKey(made.key)).toBeUndefined();
	});

	it('bans, signs in as a user, and removes an account with all it had', async () => {
		const admin = await setUp();
		const made = (await auth.createAccount(ben.email, '', { via: 'signup' }))!;
		const c = { req: { header: () => undefined }, json: (body: unknown, status = 200) => Response.json(body, { status }) } as any;
		const as = (await auth.impersonate(c, admin.user, made.account.id, { minutes: 5 }))!;
		expect((await json(call('GET', '/me', undefined, as.token))).impersonatedBy).toBe(admin.user.id);
		expect(await auth.ban(made.account.id, 'spam')).toBe(true);
		expect(await auth.banned(made.account.id)).toMatchObject({ reason: 'spam' });
		expect((await call('GET', '/me', undefined, as.token)).status).toBe(401);
		expect(await auth.unban(made.account.id)).toBe(true);
		expect(await auth.banned(made.account.id)).toBeNull();
		await auth.apiKeys.issue(made.account.id, 'theirs');
		expect(await auth.removeAccount(made.account.id)).toBe(true);
		expect(await auth.removeAccount(made.account.id)).toBe(false);
		expect(Number((await store.all('SELECT count(*) AS n FROM auth_api_keys', []))[0].n)).toBe(0);
	});

	it('undoes a transaction that throws, and one inside another is part of it', async () => {
		await expect(
			store.transaction(async () => {
				await store.run("INSERT INTO auth_limits (id, hits, reset_at) VALUES ('t:a', 1, 1)", []);
				await store.transaction(async () => void (await store.run("INSERT INTO auth_limits (id, hits, reset_at) VALUES ('t:b', 1, 1)", [])));
				throw new Error('no');
			}),
		).rejects.toThrow('no');
		expect(await store.all("SELECT id FROM auth_limits WHERE id LIKE 't:%'", [])).toEqual([]);
		expect(await store.transaction(async () => (await store.run("INSERT INTO auth_limits (id, hits, reset_at) VALUES ('t:c', 1, ?)", [Date.now() + 60_000])).changes)).toBe(1);
		expect((await store.all("SELECT id, reset_at FROM auth_limits WHERE id LIKE 't:%'", [])).map((row) => row.id)).toEqual(['t:c']);
	});

	it('uses a token and a ticket once, and neither after its time', async () => {
		const tokens = createTokens(db);
		const token = await tokens.issue('magic', 'user', 'u1', ana.email);
		const taken = await Promise.all([tokens.consume(token, 'magic'), tokens.consume(token, 'magic'), tokens.consume(token, 'magic')]);
		expect(taken.filter(Boolean)).toHaveLength(1);
		const old = await tokens.issue('magic', 'user', 'u1', ana.email);
		await store.run('UPDATE auth_tokens SET expires_at = ?', [new Date(Date.now() - 1000).toISOString()]);
		expect(await tokens.find(old, 'magic')).toBeUndefined();

		const tickets = createTickets(db);
		const ticket = await tickets.keep('test', 'u1', ana.email, 5);
		expect(await tickets.find('test', ticket)).toEqual({ subjectId: 'u1', email: ana.email });
		expect(await tickets.find('other', ticket)).toBeUndefined();
		const both = await Promise.all([tickets.take('test', ticket), tickets.take('test', ticket)]);
		expect(both.filter(Boolean)).toHaveLength(1);
		const late = await tickets.keep('test', 'u1', null, 5);
		await store.run('UPDATE auth_tickets SET expires_at = ?', [new Date(Date.now() - 1000).toISOString()]);
		expect(await tickets.take('test', late)).toBeUndefined();
	});

	it('signs in through a provider, links a second one and unlinks it', async () => {
		let state = '';
		let who = { subject: 'g1', email: ana.email, emailVerified: true };
		const client: OAuthClient = { authorizationUrl: async (_provider, flow) => ((state = flow.state), `https://idp.test/?state=${flow.state}`), complete: async () => who };
		const oauth = createOAuth<User>(db, {
			auth,
			providers: { google: { type: 'google', clientId: 'id', clientSecret: 'secret' }, github: { type: 'github', clientId: 'id', clientSecret: 'secret' } },
			urls: { page: (name) => `https://app.test/cb/${name}`, api: (name) => `https://app.test/api/${name}` },
			client,
		});
		const both = new Hono().route('/auth', auth.routes).route('/auth', oauth.routes);
		const finish = async (name: string, token?: string) => {
			const started = await json<{ binding: string }>(call('POST', `/oauth/${name}/start`, token ? { link: true } : {}, token, both));
			return call('POST', `/oauth/${name}/finish`, { callbackUrl: `https://app.test/cb/${name}?state=${state}&code=1`, binding: started.binding }, undefined, both);
		};
		const signedIn = await finish('google');
		expect(signedIn.status).toBe(200);
		const { token, user } = (await signedIn.json()) as { token: string; user: User };
		expect(user.email).toBe(ana.email);
		// the same answer cannot be used again
		expect((await call('POST', '/oauth/google/finish', { callbackUrl: `https://app.test/cb/google?state=${state}&code=1`, binding: 'x' }, undefined, both)).status).toBe(400);
		// and the same identity signs the same account in
		expect(((await (await finish('google')).json()) as { user: User }).user.id).toBe(user.id);

		who = { subject: 'gh1', email: 'other@example.com', emailVerified: true };
		expect(await json(finish('github', token))).toEqual({ linked: true });
		expect(await json<any[]>(call('GET', '/identities', undefined, token, both))).toHaveLength(2);
		expect((await call('DELETE', '/identities/github', {}, token, both)).status).toBe(204);
		// the last way in stays
		expect((await call('DELETE', '/identities/google', {}, token, both)).status).toBe(409);
	});

	it('registers a passkey and signs in with it', async () => {
		const { token, user } = await setUp();
		let n = 0;
		const webauthn: WebAuthn = {
			registrationOptions: async () => ({ challenge: `register-${++n}` }) as any,
			verifyRegistration: async () => ({ id: 'cred-1', publicKey: Buffer.from([1, 2, 3, 250]), counter: 0, transports: ['internal'] }),
			authenticationOptions: async () => ({ challenge: `login-${++n}` }) as any,
			verifyAuthentication: async ({ passkey }) => {
				expect([...passkey.publicKey]).toEqual([1, 2, 3, 250]);
				return { counter: passkey.counter + 1 };
			},
		};
		const passkeys = createPasskeys(db, {
			settings: { rpId: 'app.test', rpName: 'Test', origins: ['https://app.test'] },
			realm: userRealm,
			webauthn,
			personById: auth.accountById,
			sessionUser: auth.userForToken,
			startSession: (c, person, via) => auth.signIn(c, person as User, via, true),
			ticketUser: auth.ticketUser,
			finishTicket: (c, ticket, person, via) => auth.finishTicket(c, ticket, person as User, via),
			confirm: (c, person, password) => auth.confirm(c, person as User, password),
			revokeTickets: auth.revokeTickets,
			limits: databaseLimits(db),
		});
		const both = new Hono().route('/auth', auth.routes).route('/auth', passkeys.routes);
		const options = await json<{ challenge: string }>(call('POST', '/passkeys/options', undefined, token, both));
		const added = await call('POST', '/passkeys', { password: ana.password, name: 'Laptop', response: { id: 'cred-1', response: { clientDataJSON: clientData(options.challenge) } } }, token, both);
		expect(added.status).toBe(201);
		expect(await json<any[]>(call('GET', '/passkeys', undefined, token, both))).toHaveLength(1);

		const login = await json<{ challenge: string }>(call('POST', '/passkey/options', undefined, undefined, both));
		const answer = { response: { id: 'cred-1', response: { clientDataJSON: clientData(login.challenge) } } };
		const signedIn = await call('POST', '/passkey/login', answer, undefined, both);
		expect(signedIn.status).toBe(200);
		expect(((await signedIn.json()) as { user: User }).user.id).toBe(user.id);
		// the challenge is used up
		expect((await call('POST', '/passkey/login', answer, undefined, both)).status).toBe(401);
		expect((await call('DELETE', '/passkeys/cred-1', { password: ana.password }, token, both)).status).toBe(204);
	});
});

describe('the Drizzle schemas', () => {
	const schemas: [Dialect, Record<string, any>, (table: any) => any][] = [
		['sqlite', sqliteTables(), sqliteConfig],
		['postgres', pgTables(), pgConfig],
		['mysql', mysqlTables(), mysqlConfig],
	];

	it.each(schemas)('say what createTables makes: %s', (dialect, schema, config) => {
		const made = Object.values(schema).map((table) => config(table));
		expect(made.map((table) => table.name).sort()).toEqual(tables.map((table) => table.name).sort());
		for (const table of tables) {
			const theirs = made.find((t) => t.name === table.name)!;
			const primary: string[] = theirs.primaryKeys.flatMap((key: any) => key.columns.map((column: any) => column.name));
			expect(
				theirs.columns.map((column: any) => ({
					name: column.name,
					type: column.getSQLType().toLowerCase(),
					required: column.notNull && !column.primary && !primary.includes(column.name),
					primary: column.primary || primary.includes(column.name),
				})),
				table.name,
			).toEqual(
				table.columns.map((column) => ({
					name: column.name,
					type: columnType(dialect, column.kind).toLowerCase().replace(/ character set .*$/, ''),
					required: !!column.required && !column.primary && !table.primary?.includes(column.name),
					primary: !!column.primary || !!table.primary?.includes(column.name),
				})),
			);
			expect(theirs.indexes.map((index: any) => index.config.name).sort(), table.name).toEqual(Object.keys(table.indexes ?? {}).sort());
			expect(theirs.foreignKeys.length, table.name).toBe(table.columns.filter((column) => column.references).length);
		}
		expect(tableStatements(dialect).filter((statement) => statement.startsWith('CREATE TABLE'))).toHaveLength(tables.length);
	});

	it('take the columns of the app, typed', () => {
		const { users } = sqliteTables({ role: sqliteText('role').notNull().default('member') });
		expect(users.role.name).toBe('role');
		expect(users.email.name).toBe('email');
	});
});
