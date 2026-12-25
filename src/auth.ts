import { randomBytes, randomInt, randomUUID } from 'node:crypto';
import { Hono, type Context } from 'hono';
import * as v from 'valibot';
import { createApiKeys, type ApiKey } from './api-keys.ts';
import { emailSchema, hashPassword, hashToken, lockMinutes, maxFailures, passwordSchema, verifyPassword, type PasswordCheck } from './crypto.ts';
import { missingColumns, userRealm, type Db, type SqlValue } from './db.ts';
import type { Account, AuthEvent, NewAccount } from './events.ts';
import { createInvites } from './invites.ts';
import { memoryLimits, type Limits } from './limits.ts';
import { bearerSession, type SessionTransport } from './session.ts';
import type { createTokens } from './tokens.ts';
import { createTwoFactor } from './two-factor.ts';
import { inTransaction } from './tx.ts';

const ticketMinutes = 5;
const tokenFormat = /^[A-Za-z0-9_-]{43}$/;
const isToken = (value: unknown): value is string => typeof value === 'string' && tokenFormat.test(value);
const normalizeIp = (raw: string | null | undefined): string | null => {
	const trimmed = raw?.trim().toLowerCase();
	if (!trimmed) return null;
	return (trimmed.startsWith('::ffff:') ? trimmed.slice(7) : trimmed) || null;
};

const credentials = v.object({ email: emailSchema, password: passwordSchema });

/** The kinds of emailed link `links.url` is asked for. */
export type LinkKind = 'reset' | 'magic' | 'verify' | 'email';

/** A session as its owner sees it in a list. */
export type SessionInfo = {
	id: string;
	userId: string;
	createdAt: string | null;
	lastUsedAt: string | null;
	expiresAt: string;
	userAgent: string | null;
	address: string | null;
	/** The id of the admin who is signed in as this user, when the session is such a one. */
	impersonatedBy: string | null;
};
/** What the app gives `createAuth`. `U` is an account as the app sees it: its id, email and the columns the app asked for. */
export type AuthOptions<U extends Account> = {
	/** What the app adds to `/me`, such as what the user may do. */
	me: (user: U) => Record<string, unknown>;
	/** The name an authenticator app shows for the account. */
	issuer: string;
	/** Columns of `users` the app owns, read with the id and email into every `U`, such as `role`. */
	columns?: readonly string[];
	/** The columns of a new account, or null to refuse it. Runs when the row is made, so no column default can slip in. */
	newAccount: (how: NewAccount) => Record<string, SqlValue> | null;
	/** Whether every user must turn on two-factor login. */
	twoFactorRequired?: () => boolean;
	passwordLogin?: boolean;
	/** The providers people can sign in through, for the login page. */
	providers?: { name: string; label: string }[];
	/** Whether users can sign in with a passkey, for the login page. */
	passkeys?: boolean;
	/** More for the login page's `/status`, such as a theme. */
	status?: Record<string, unknown>;
	/** Who a request is from when something outside knows, such as a login proxy. A refusal is sent with its status. */
	external?: (request: Request) => Promise<{ user: U } | { refused: string; status: 403 | 500 } | null>;
	/**
	 * Emailed links: the tokens, where the links go, and a way to send. Without it there are none. `url` is asked for a
	 * `reset` and a `magic` link, for the `verify` link of a sign-up and for the `email` link that confirms a new address.
	 * `codes` adds six-digit sign-in codes by email.
	 */
	links?: { tokens: ReturnType<typeof createTokens>; magic: boolean; codes?: boolean; url: (kind: LinkKind, token: string) => string; send: (to: string, subject: string, text: string) => void };
	/** The client's address, for limits. */
	addressOf?: (c: Context) => string | null;
	onEvent?: (c: Context, event: AuthEvent) => void;
	/** How a session's token travels. The default is a bearer token; `cookieSession()` keeps it in an `HttpOnly` cookie. */
	session?: SessionTransport;
	/** How long a session lasts, in days (default 30), and whether using it starts that time again (default false). */
	sessions?: { days?: number; renew?: boolean };
	/** Where the limits are kept. The default is this process's memory; `databaseLimits(db)` shares them. */
	limits?: Limits;
	/** A secret of the app, 32 characters or more. With it the authenticator secrets are stored encrypted. */
	encryptionKey?: string;
	/** Says what is wrong with a new password, or null. `breachedPassword()` is one. Runs wherever a password is set. */
	checkPassword?: PasswordCheck;
	/**
	 * Lets anyone make an account at `POST /signup`; `newAccount` is asked with `{ via: 'signup' }`. With `links` the
	 * account is made only after the emailed link is opened, unless `verify` is false. A form that fills the field
	 * named by `honeypot` (default `website`) is taken for a bot's.
	 */
	signUp?: boolean | { verify?: boolean; honeypot?: string };
	/** Lets users change their email address at `POST /email`, confirmed by a link to the new one. Needs `links`. */
	changeEmail?: boolean;
	/** Whether this user may delete their own account at `POST /account/delete`. Without it nobody may. */
	mayDeleteAccount?: (user: U) => boolean | Promise<boolean>;
	/** Lets users make API keys at `/api-keys`. `auth.userForApiKey` and `auth.apiKeys` work without it. */
	apiKeys?: boolean;
};

/** What `createAuth` gives: the routes, and what the other routers and the app use them for. */
export type Auth<U extends Account> = {
	routes: Hono;
	/** The user a session token belongs to, or undefined when it is unknown or expired. */
	userForToken(token: string): U | undefined;
	/** The signed-in user of a request, by the token the session transport reads from it. */
	userOf(c: Context): U | undefined;
	/** The session token of a request, wherever the session transport keeps it. */
	tokenOf(c: Context): string | undefined;
	/** The session transport in use, for the other routers and for the app's own check of `refuses`. */
	session: SessionTransport;
	/** An admin requires two-factor login and this user hasn't turned it on. */
	mustSetUpTwoFactor(userId: string): boolean;
	/** Finishes a sign-in that someone else vouched for, as a provider does: the code step when it is on, else a session. */
	signIn(c: Context, user: U, via: string, skipCode?: boolean): Response;
	/** The user a ticket of the code step is for; undefined when it is unknown or expired, or two-factor login is off. */
	ticketUser(ticket: unknown): U | undefined;
	/** Ends the code step with something done elsewhere, such as a passkey. */
	finishTicket(c: Context, ticket: string, user: U, via: string): Response;
	/** Asks a signed-in user to prove who they are again; null when it is proved, else the answer to send. */
	confirm(c: Context, user: U, password: unknown): Promise<Response | null>;
	/** Ends all sessions of the account except the current bearer token (or all sessions if omitted), and drops pending login tickets. */
	revokeOtherSessions(userId: string, currentToken?: string): void;
	/** Drops any pending two-factor login tickets of the account. */
	revokeTickets(userId: string): void;
	accountById(id: string): U | undefined;
	accountByEmail(email: string): U | undefined;
	/** Makes an account. Null when the app refuses the reason. `values` are the columns the app gave it. */
	createAccount(email: string, passwordHash: string, how: NewAccount): { account: U; values: Record<string, SqlValue> } | null;
	/** The session of a request: its id, its times and who is impersonating, or undefined. */
	sessionOf(c: Context): SessionInfo | undefined;
	/** The open sessions of an account, newest first. */
	sessions(userId: string): SessionInfo[];
	/** Ends one session by its id. With `userId`, only when it is that account's. False when there is none. */
	revokeSession(id: string, userId?: string): boolean;
	/** The API keys: `issue`, `verify`, `list`, `revoke`. */
	apiKeys: ReturnType<typeof createApiKeys>;
	/** The user an API key belongs to and the key's record, or undefined when it is unknown, expired or the user is banned. */
	userForApiKey(key: unknown): { user: U; key: ApiKey } | undefined;
	/** Shuts an account out: its sessions end, and it cannot sign in until `unban`. False when there is no such account. */
	ban(userId: string, reason?: string): boolean;
	unban(userId: string): boolean;
	/** When and why an account was banned, or null. */
	banned(userId: string): { at: string; reason: string | null } | null;
	/**
	 * A short session as another user, for an admin of the app; who may do this is the app's to check. The session is
	 * marked with the admin's id, cannot be renewed and cannot confirm anything that asks for the password. Null when
	 * the user is unknown or banned.
	 */
	impersonate(c: Context, admin: U, userId: string, options?: { minutes?: number }): { token: string; user: U; expiresAt: string } | null;
	/** Deletes an account and everything of it the library keeps. False when there is none. */
	removeAccount(userId: string): boolean;
};

/** Logging in, the first-run setup and accepting invites. */
export function createAuth<U extends Account>(
	db: Db,
	{
		me,
		issuer,
		columns = [],
		newAccount,
		twoFactorRequired,
		passwordLogin = true,
		providers,
		passkeys,
		status,
		external,
		links,
		addressOf,
		onEvent,
		session = bearerSession,
		sessions: { days: sessionDays = 30, renew = false } = {},
		limits = memoryLimits,
		encryptionKey,
		checkPassword,
		signUp = false,
		changeEmail = false,
		mayDeleteAccount,
		apiKeys: apiKeyRoutes = false,
	}: AuthOptions<U>,
): Auth<U> {
	const realm = userRealm.event.realm;
	const lacking = missingColumns(db);
	if (lacking.length) throw new Error(`brace-auth: the database was made by an earlier version and lacks ${lacking.join(', ')}. Call createTables(db) or upgradeTables(db) before createAuth.`);
	const selected = ['id', 'email', ...columns];
	/** An account as the app sees it: only the columns it asked for, never the password hash or the secrets. */
	const pick = (row: Record<string, unknown>) => Object.fromEntries(selected.map((name) => [name, row[name]])) as U;
	const countUsers = db.prepare('SELECT count(*) AS n FROM users');
	const userByEmail = db.prepare('SELECT * FROM users WHERE email = ?');
	const setPassword = db.prepare('UPDATE users SET password_hash = ? WHERE id = ?');
	const deleteSessionsOf = db.prepare('DELETE FROM sessions WHERE user_id = ?');
	const deleteOtherSessions = db.prepare('DELETE FROM sessions WHERE user_id = ? AND token_hash != ?');
	const invites = createInvites(db);
	const insertSession = db.prepare('INSERT INTO sessions (token_hash, user_id, expires_at, id, created_at, last_used_at, user_agent, address, impersonated_by) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)');
	const sessionColumns = 'sessions.id AS session_id, sessions.user_id AS session_user_id, sessions.created_at AS session_created_at, sessions.last_used_at AS session_last_used_at, sessions.expires_at AS session_expires_at, sessions.user_agent AS session_user_agent, sessions.address AS session_address, sessions.impersonated_by AS session_impersonated_by';
	// a banned account's sessions are ended when it is banned; the check here is for one made in between
	const sessionUser = db.prepare(
		`SELECT ${sessionColumns}, ${selected.map((name) => `users.${name}`).join(', ')} FROM sessions JOIN users ON users.id = sessions.user_id WHERE token_hash = ? AND expires_at > ? AND users.banned_at IS NULL`,
	);
	const sessionsOfUser = db.prepare(`SELECT ${sessionColumns} FROM sessions WHERE user_id = ? AND expires_at > ? ORDER BY created_at DESC`);
	const touchSession = db.prepare('UPDATE sessions SET last_used_at = ?, expires_at = ? WHERE token_hash = ?');
	const deleteSessionById = db.prepare('DELETE FROM sessions WHERE id = ? AND (? IS NULL OR user_id = ?)');
	const banState = db.prepare('SELECT banned_at, ban_reason FROM users WHERE id = ?');
	const setBan = db.prepare('UPDATE users SET banned_at = ?, ban_reason = ? WHERE id = ?');
	const setEmail = db.prepare('UPDATE users SET email = ? WHERE id = ?');
	const deleteImpersonations = db.prepare('DELETE FROM sessions WHERE impersonated_by = ?');
	const keys = createApiKeys(db);
	const deleteSession = db.prepare('DELETE FROM sessions WHERE token_hash = ?');
	const deleteExpired = db.prepare('DELETE FROM sessions WHERE expires_at <= ?');
	const userById = db.prepare(`SELECT ${selected.join(', ')} FROM users WHERE id = ?`);

	const factors = createTwoFactor(db, userRealm, { key: encryptionKey });
	const { state: twoFactor, enabled, newBackupCodes, useCode } = factors;
	const required = () => twoFactorRequired?.() ?? false;

	const signUpOn = !!signUp && passwordLogin;
	const signUpOptions = typeof signUp === 'object' ? signUp : {};
	const verifySignUp = signUpOptions.verify ?? !!links;
	if (signUpOn && verifySignUp && !links) throw new Error('brace-auth: signUp with verify needs links, to send the email');

	const setupRequired = () => (countUsers.get() as { n: number }).n === 0;

	/** A new session. The request says where it began; an impersonating admin and a shorter life are for `impersonate`. */
	const startSession = (userId: string, c?: Context, { impersonatedBy = null, minutes = sessionDays * 1440 }: { impersonatedBy?: string | null; minutes?: number } = {}) => {
		const token = randomBytes(32).toString('base64url');
		const now = Date.now();
		const at = new Date(now).toISOString();
		deleteExpired.run(at);
		insertSession.run(
			hashToken(token),
			userId,
			new Date(now + minutes * 60_000).toISOString(),
			randomUUID(),
			at,
			at,
			c?.req.header('user-agent')?.slice(0, 200) ?? null,
			(c && normalizeIp(addressOf?.(c))) || null,
			impersonatedBy,
		);
		return token;
	};

	const toSession = (row: Record<string, unknown>): SessionInfo => ({
		id: row.session_id as string,
		userId: row.session_user_id as string,
		createdAt: row.session_created_at as string | null,
		lastUsedAt: row.session_last_used_at as string | null,
		expiresAt: row.session_expires_at as string,
		userAgent: row.session_user_agent as string | null,
		address: row.session_address as string | null,
		impersonatedBy: row.session_impersonated_by as string | null,
	});

	/** The user and the session of a token. Notes that the session was used, at most once a minute, and renews it when asked. */
	const lookUp = (token: string): { user: U; session: SessionInfo; renewed: boolean } | undefined => {
		const hash = hashToken(token);
		const now = Date.now();
		const row = sessionUser.get(hash, new Date(now).toISOString()) as Record<string, unknown> | undefined;
		if (!row) return undefined;
		const found = toSession(row);
		let renewed = false;
		if (!found.lastUsedAt || now - Date.parse(found.lastUsedAt) > 60_000) {
			found.lastUsedAt = new Date(now).toISOString();
			renewed = renew && !found.impersonatedBy;
			if (renewed) found.expiresAt = new Date(now + sessionDays * 86_400_000).toISOString();
			touchSession.run(found.lastUsedAt, found.expiresAt, hash);
		}
		return { user: pick(row), session: found, renewed };
	};

	/** The user a session token belongs to, or undefined when it is unknown or expired. */
	const userForToken = (token: string): U | undefined => lookUp(token)?.user;

	const tokenOf = (c: Context) => session.read(c);
	/** The user and the session of a request. A renewed session is told to the transport, so a cookie lasts as long. */
	const signedInAs = (c: Context) => {
		const token = tokenOf(c);
		const found = token ? lookUp(token) : undefined;
		if (found?.renewed) session.renew?.(c, token!);
		return found;
	};
	const userOf = (c: Context) => signedInAs(c)?.user;
	const sessionOf = (c: Context) => signedInAs(c)?.session;
	/** The answer for an admin who is signed in as the user and tries what only the user may do; null otherwise. */
	const notTheUser = (c: Context) => (sessionOf(c)?.impersonatedBy ? c.json({ error: 'impersonating' }, 403) : null);

	const banned = (userId: string) => {
		const row = banState.get(userId) as { banned_at: string | null; ban_reason: string | null } | undefined;
		return row?.banned_at ? { at: row.banned_at, reason: row.ban_reason } : null;
	};
	const shutOut = (c: Context, user: { id: string; email: string }) => {
		if (!banned(user.id)) return null;
		onEvent?.(c, { action: 'auth.login_failed', actor: user.email, details: { banned: true }, always: true });
		return c.json({ error: 'banned' }, 403);
	};

	/** The answer for a password the app's own check refuses, shaped like a failed schema; null when it may be used. */
	const weak = async (c: Context, password: string, email: string) => {
		const reason = await checkPassword?.(password, { email });
		return reason ? c.json({ error: 'invalid', issues: { password: [reason] } }, 400) : null;
	};
	/** Hands a new session's token to the transport; what is left of it for the answer. */
	const shown = (c: Context, token: string) => {
		const inAnswer = session.start(c, token);
		return inAnswer === undefined ? {} : { token: inAnswer };
	};

	const accountById = (id: string) => userById.get(id) as U | undefined;
	const accountByEmail = (email: string) => {
		const row = userByEmail.get(email) as Record<string, unknown> | undefined;
		return row && pick(row);
	};

	/** Makes an account. Null when the app refuses the reason. `values` are the columns the app gave it. */
	const createAccount = (email: string, passwordHash: string, how: NewAccount) => {
		const values = newAccount(how);
		if (!values) return null;
		const id = randomUUID();
		const names = Object.keys(values);
		db.prepare(`INSERT INTO users (id, email, password_hash, created_at${names.map((name) => `, ${name}`).join('')}) VALUES (?, ?, ?, ?${', ?'.repeat(names.length)})`).run(
			id,
			email,
			passwordHash,
			new Date().toISOString(),
			...names.map((name) => values[name]),
		);
		return { account: accountById(id)!, values };
	};

	// Failed logins per email and per client address.
	const failures = limits('login.email', { max: maxFailures, windowMs: lockMinutes * 60_000 });
	const failuresFrom = limits('login.address', { max: 30, windowMs: lockMinutes * 60_000 });

	const tooMany = (c: Context, wait: number) => {
		c.header('Retry-After', String(wait));
		return c.json({ error: 'too_many_attempts', retryAfter: wait }, 429);
	};

	// What the password step hands to the code step, in memory like the failures above.
	const tickets = new Map<string, { userId: string; email: string; until: number }>();
	const newTicket = (user: { id: string; email: string }) => {
		const now = Date.now();
		for (const [key, old] of tickets) if (old.until <= now) tickets.delete(key);
		const ticket = randomBytes(32).toString('base64url');
		tickets.set(hashToken(ticket), { userId: user.id, email: user.email, until: now + ticketMinutes * 60_000 });
		return ticket;
	};
	const revokeTickets = (userId: string) => {
		for (const [key, entry] of tickets) if (entry.userId === userId) tickets.delete(key);
	};
	const revokeOtherSessions = (userId: string, currentToken?: string) => {
		if (currentToken) deleteOtherSessions.run(userId, hashToken(currentToken));
		else deleteSessionsOf.run(userId);
		revokeTickets(userId);
	};

	// Serialize concurrent first-run setup calls in-process before hashing so two racers don't both pay scrypt.
	let setupLock: Promise<unknown> = Promise.resolve();

	// a hash to check against when the email is unknown or the account has no password, so all failures take as long
	const dummyHash = hashPassword(randomUUID());

	const routes = new Hono();

	if (session.refuses) {
		routes.use(async (c, next) => {
			if (session.refuses!(c)) return c.json({ error: 'cross_site' }, 403);
			await next();
		});
	}

	routes.get('/status', (c) =>
		c.json({
			setupRequired: passwordLogin && setupRequired(),
			...(providers?.length ? { providers } : {}),
			...(passkeys ? { passkeys: true } : {}),
			...(links && passwordLogin ? { passwordReset: true, ...(links.magic ? { magicLinks: true } : {}), ...(links.codes ? { emailCodes: true } : {}) } : {}),
			...(signUpOn ? { signUp: true } : {}),
			...(external ? { outside: true, passwordLogin } : {}),
			...status,
		}),
	);

	if (!passwordLogin) {
		const off = (c: Context) => c.json({ error: 'password_login_off' }, 404);
		for (const path of ['/setup', '/login', '/login/code', '/invite/:token']) routes.post(path, off);
	}

	routes.post('/setup', async (c) => {
		const parsed = v.safeParse(credentials, await c.req.json().catch(() => null));
		if (!parsed.success) return c.json({ error: 'invalid', issues: v.flatten(parsed.issues).nested }, 400);
		if (!setupRequired()) return c.json({ error: 'setup_done' }, 409);
		const refusedPassword = await weak(c, parsed.output.password, parsed.output.email);
		if (refusedPassword) return refusedPassword;
		const run = setupLock.then(async () => {
			if (!setupRequired()) return c.json({ error: 'setup_done' }, 409);
			const hash = await hashPassword(parsed.output.password);
			// Re-check and insert inside BEGIN IMMEDIATE (never held across await) to prevent cross-process TOCTOU.
			const result = inTransaction(db, () => {
				if (!setupRequired()) return { error: 'setup_done' as const, status: 409 as const };
				const made = createAccount(parsed.output.email, hash, { via: 'setup' });
				if (!made) return { error: 'refused' as const, status: 403 as const };
				return { token: startSession(made.account.id, c), user: made.account };
			});
			if ('error' in result) return c.json({ error: result.error }, result.status);
			onEvent?.(c, { action: 'auth.setup', actor: result.user.email, realm, subjectId: result.user.id });
			return c.json({ ...shown(c, result.token), user: result.user }, 201);
		});
		setupLock = run.catch(() => {});
		return run;
	});

	routes.post('/login', async (c) => {
		const body: any = await c.req.json().catch(() => null);
		// no address is longer, and what is given here becomes the key of a limit
		const email = typeof body?.email === 'string' ? body.email.trim().toLowerCase().slice(0, 254) : '';
		const password = typeof body?.password === 'string' ? body.password : '';
		const ip = normalizeIp(addressOf?.(c));

		// failures are logged too, which is what a log of logins is for
		onEvent?.(c, { action: 'auth.login_failed', actor: email, always: true });
		const wait = Math.max(failures.blocked(email), ip ? failuresFrom.blocked(ip) : 0);
		if (wait) {
			onEvent?.(c, { action: 'auth.login_failed', actor: email, details: { locked: true }, always: true });
			return tooMany(c, wait);
		}
		const row = userByEmail.get(email) as (Record<string, unknown> & { id: string; email: string; password_hash: string }) | undefined;
		// OAuth-only accounts store password_hash = ''; fall back with || so they still take the dummy scrypt check.
		const ok = await verifyPassword(password, row?.password_hash || (await dummyHash));
		if (!row || !row.password_hash || !ok) {
			failures.hit(email);
			if (ip) failuresFrom.hit(ip);
			return c.json({ error: 'invalid_credentials' }, 401);
		}
		// told only to someone who knows the password
		const out = shutOut(c, row);
		if (out) return out;
		if (enabled(row.id)) {
			// the failures are kept: the right password mustn't buy more guesses at the code
			onEvent?.(c, { action: 'auth.login_password', actor: row.email, realm, subjectId: row.id });
			return c.json({ twoFactor: true, ticket: newTicket(row) });
		}
		failures.clear(email);
		onEvent?.(c, { action: 'auth.login', actor: row.email, realm, subjectId: row.id });
		return c.json({ ...shown(c, startSession(row.id, c)), user: pick(row) });
	});

	routes.post('/login/code', async (c) => {
		const ip = normalizeIp(addressOf?.(c));
		const ipWait = ip ? failuresFrom.blocked(ip) : 0;
		if (ipWait) {
			onEvent?.(c, { action: 'auth.login_failed', actor: '', details: { step: 'code', locked: true }, always: true });
			return tooMany(c, ipWait);
		}
		const body: any = await c.req.json().catch(() => null);
		const key = hashToken(typeof body?.ticket === 'string' ? body.ticket : '');
		const ticket = tickets.get(key);
		const user = ticket && ticket.until > Date.now() ? (userById.get(ticket.userId) as U | undefined) : undefined;
		if (!ticket || !user || !enabled(user.id) || banned(user.id)) {
			if (ip) failuresFrom.hit(ip);
			return c.json({ error: 'login_expired' }, 401);
		}
		onEvent?.(c, { action: 'auth.login_failed', actor: ticket.email, details: { step: 'code' }, always: true });
		const wait = failures.blocked(ticket.email);
		if (wait) return tooMany(c, wait);
		const used = useCode(user.id, body?.code);
		if (!used) {
			failures.hit(ticket.email);
			if (ip) failuresFrom.hit(ip);
			return c.json({ error: 'invalid_code' }, 401);
		}
		tickets.delete(key);
		failures.clear(ticket.email);
		onEvent?.(c, { action: 'auth.login', actor: user.email, realm, subjectId: user.id, details: { twoFactor: used } });
		return c.json({ ...shown(c, startSession(user.id, c)), user });
	});

	routes.post('/logout', (c) => {
		const token = tokenOf(c);
		const user = token ? userForToken(token) : undefined;
		if (user) onEvent?.(c, { action: 'auth.logout', actor: user.email, realm, subjectId: user.id });
		if (token) deleteSession.run(hashToken(token));
		session.end(c);
		return c.body(null, 204);
	});

	routes.get('/me', async (c) => {
		const found = await external?.(c.req.raw);
		if (found) {
			if ('refused' in found) return c.json({ error: found.refused }, found.status);
			return c.json({ user: found.user, ...me(found.user), twoFactor: { enabled: false, required: false }, outside: true });
		}
		const signedIn = signedInAs(c);
		if (!signedIn) return c.json({ error: 'unauthorized' }, 401);
		const { user } = signedIn;
		return c.json({ user, ...me(user), twoFactor: { enabled: enabled(user.id), required: required() }, ...(signedIn.session.impersonatedBy ? { impersonatedBy: signedIn.session.impersonatedBy } : {}) });
	});

	// Setting up two-factor login. These are mounted before the token check of the other routes,
	// so a user who must set it up can still reach them.
	const signedIn = userOf;

	const otpSetup = (email: string, secret: Buffer) => factors.otpSetup(email, secret, issuer);

	routes.get('/two-factor', (c) => {
		const user = signedIn(c);
		if (!user) return c.json({ error: 'unauthorized' }, 401);
		const row = twoFactor(user.id);
		if (!row) return c.json({ error: 'unauthorized' }, 401);
		return c.json({
			enabled: !!row.totp_enabled_at,
			enabledAt: row.totp_enabled_at,
			backupCodes: row.backup_codes ? (JSON.parse(row.backup_codes) as string[]).length : 0,
			required: required(),
			setup: row.totp_secret && !row.totp_enabled_at && factors.secret(user.id) ? otpSetup(user.email, factors.secret(user.id)!) : null,
		});
	});

	routes.post('/two-factor/setup', (c) => {
		const user = signedIn(c);
		if (!user) return c.json({ error: 'unauthorized' }, 401);
		const denied = notTheUser(c);
		if (denied) return denied;
		if (enabled(user.id)) return c.json({ error: 'already_enabled' }, 409);
		const secret = factors.begin(user.id);
		onEvent?.(c, { action: 'auth.two_factor_setup', actor: user.email, realm, subjectId: user.id });
		return c.json(otpSetup(user.email, secret));
	});

	/** A route that changes two-factor login and takes a code, under the same limit as logging in. */
	const withCode = (path: string, action: string, wanted: 'on' | 'off', run: (c: Context, user: U) => Response, confirmFirst = false) =>
		routes.post(path, async (c) => {
			const user = signedIn(c);
			if (!user) return c.json({ error: 'unauthorized' }, 401);
			const body: any = await c.req.json().catch(() => null);
			const checkState = (id: string) => {
				const row = twoFactor(id);
				if (!row) return c.json({ error: 'unauthorized' }, 401);
				if (wanted === 'on' && !row.totp_enabled_at) return c.json({ error: 'not_enabled' }, 409);
				if (wanted === 'off' && row.totp_enabled_at) return c.json({ error: 'already_enabled' }, 409);
				if (!row.totp_secret) return c.json({ error: 'no_setup' }, 409);
				return null;
			};
			let current = signedIn(c);
			if (!current || current.id !== user.id) return c.json({ error: 'unauthorized' }, 401);
			const invalidState = checkState(current.id);
			if (invalidState) return invalidState;
			if (confirmFirst) {
				const denied = await confirm(c, current, body?.password);
				if (denied) return denied;
				current = signedIn(c);
				if (!current || current.id !== user.id) return c.json({ error: 'unauthorized' }, 401);
				const recheck = checkState(current.id);
				if (recheck) return recheck;
			}
			const wait = failures.blocked(current.email);
			if (wait) return tooMany(c, wait);
			if (!useCode(current.id, body?.code)) {
				onEvent?.(c, { action: 'auth.two_factor_failed', actor: current.email, realm, subjectId: current.id, always: true });
				failures.hit(current.email);
				return c.json({ error: 'invalid_code' }, 400);
			}
			onEvent?.(c, { action, actor: current.email, realm, subjectId: current.id });
			return run(c, current);
		});

	withCode(
		'/two-factor/enable',
		'auth.two_factor_enable',
		'off',
		(c, user) => {
			factors.turnOn(user.id);
			const backupCodes = newBackupCodes(user.id);
			revokeOtherSessions(user.id, tokenOf(c));
			return c.json({ backupCodes });
		},
		true,
	);
	withCode('/two-factor/backup-codes', 'auth.backup_codes', 'on', (c, user) => c.json({ backupCodes: newBackupCodes(user.id) }));
	withCode(
		'/two-factor/disable',
		'auth.two_factor_disable',
		'on',
		(c, user) => {
			factors.reset(user.id);
			revokeOtherSessions(user.id, tokenOf(c));
			return c.body(null, 204);
		},
		true,
	);

	routes.get('/invite/:token', (c) => {
		const invite = invites.find(c.req.param('token'));
		if (!invite) return c.json({ error: 'not_found' }, 404);
		return c.json({ email: invite.email, ...invite.data, reset: invite.userId !== null });
	});

	// An invite makes a new user; a reset link sets a new password and ends the user's sessions.
	routes.post('/invite/:token', async (c) => {
		const token = c.req.param('token');
		const body: any = await c.req.json().catch(() => null);
		const parsed = v.safeParse(v.object({ password: passwordSchema }), body);
		if (!parsed.success) return c.json({ error: 'invalid', issues: v.flatten(parsed.issues).nested }, 400);
		const invited = isToken(token) ? invites.find(token) : undefined;
		if (!invited) return c.json({ error: 'not_found' }, 404);
		const refusedPassword = await weak(c, parsed.output.password, invited.email);
		if (refusedPassword) return refusedPassword;
		const hash = await hashPassword(parsed.output.password);
		const result = inTransaction(db, () => {
			// looked up again inside the transaction after hashing, so the same link can't be used twice at once
			const invite = invites.find(token);
			if (!invite) return { error: 'not_found' as const, status: 404 as const };
			let user: U;
			let values: Record<string, SqlValue> | null = null;
			if (invite.userId) {
				user = userById.get(invite.userId) as U;
				if (banned(user.id)) return { error: 'banned' as const, status: 403 as const };
				setPassword.run(hash, user.id);
				deleteSessionsOf.run(user.id);
				revokeTickets(user.id);
			} else {
				if (userByEmail.get(invite.email)) return { error: 'email_taken' as const, status: 409 as const };
				const made = createAccount(invite.email, hash, { via: 'invite', data: invite.data });
				if (!made) return { error: 'refused' as const, status: 403 as const };
				user = made.account;
				values = made.values;
			}
			invites.use(invite.id);
			const isReset = invite.userId !== null;
			return isReset && enabled(user.id)
				? { user, values, isReset, ticket: newTicket(user) }
				: { user, values, isReset, session: startSession(user.id, c) };
		});
		if ('error' in result) return c.json({ error: result.error }, result.status);
		onEvent?.(c, {
			action: result.isReset ? 'user.password_reset' : 'user.join',
			actor: result.user.email,
			realm,
			subjectId: result.user.id,
			details: result.values,
		});
		// a reset link sets the password only: the code is still asked for
		if ('ticket' in result) return c.json({ twoFactor: true, ticket: result.ticket });
		return c.json({ ...shown(c, result.session), user: result.user }, result.isReset ? 200 : 201);
	});

	// Links by email. The answer to asking for one is the same whether the email has an account or not, and the
	// limits are the same too, so neither tells anyone which emails are users.
	if (links && passwordLogin) {
		const perEmail = limits('link.email', { max: 5, windowMs: 3_600_000 });
		const perAddress = limits('link.address', { max: 20, windowMs: 3_600_000 });
		const sendLink = (kind: 'reset' | 'magic', path: string, subject: string, intro: string) =>
			routes.post(`/${path}`, async (c) => {
				if (kind === 'magic' && !links.magic) return c.json({ error: 'not_found' }, 404);
				const body: any = await c.req.json().catch(() => null);
				const parsed = v.safeParse(v.object({ email: emailSchema }), body);
				if (!parsed.success) return c.json({ error: 'invalid', issues: v.flatten(parsed.issues).nested }, 400);
				const { email } = parsed.output;
				const ip = normalizeIp(addressOf?.(c));
				const wait = Math.max(perEmail.hit(`${kind}:${email}`), ip ? perAddress.hit(`${kind}:${ip}`) : 0);
				if (wait) return tooMany(c, wait);
				const user = accountByEmail(email);
				if (user) {
					const token = links.tokens.issue(kind, userRealm.subject, user.id, user.email);
					links.send(user.email, subject, `${intro}\n\n${links.url(kind, token)}\n`);
				}
				onEvent?.(c, { action: 'auth.link_requested', actor: email, details: { kind }, always: true });
				return c.json({ ok: true }, 202);
			});
		sendLink('reset', 'password-reset', 'Reset your password', 'Somebody asked to reset the password of this account. The link works once, for 30 minutes. If it was not you, ignore this email.');
		sendLink('magic', 'magic-link', 'Your sign-in link', 'Open this link to sign in. It works once, for 15 minutes. If it was not you, ignore this email.');

		routes.post('/password-reset/confirm', async (c) => {
			const body: any = await c.req.json().catch(() => null);
			const parsed = v.safeParse(v.object({ password: passwordSchema }), body);
			if (!parsed.success) return c.json({ error: 'invalid', issues: v.flatten(parsed.issues).nested }, 400);
			const token = (body as { token?: unknown } | null)?.token;
			if (!isToken(token)) return c.json({ error: 'not_found' }, 404);
			const asked = links.tokens.find(token, 'reset');
			if (asked?.subject !== userRealm.subject) return c.json({ error: 'not_found' }, 404);
			const refusedPassword = await weak(c, parsed.output.password, asked.email);
			if (refusedPassword) return refusedPassword;
			const hash = await hashPassword(parsed.output.password);
			const user = inTransaction(db, () => {
				// used up inside the transaction after hashing, by one statement, so the same link can't be used twice at once
				const used = links.tokens.consume(token, 'reset');
				const found = used?.subject === userRealm.subject ? (userById.get(used.subject_id) as U | undefined) : undefined;
				if (!found) return undefined;
				setPassword.run(hash, found.id);
				deleteSessionsOf.run(found.id);
				revokeTickets(found.id);
				// a passkey added by whoever held a session must not outlive the reset
				db.prepare(`DELETE FROM ${userRealm.passkeys} WHERE ${userRealm.idColumn} = ?`).run(found.id);
				// nor a key made by them
				keys.revokeAll(found.id);
				links.tokens.revoke(userRealm.subject, found.id);
				return found;
			});
			if (!user) return c.json({ error: 'not_found' }, 404);
			onEvent?.(c, { action: 'auth.password_reset', actor: user.email, realm, subjectId: user.id });
			// the password only: signing in still takes the login, with the code when it is on
			return c.json({ ok: true });
		});

		/** Ends a sign-in that the person's mailbox vouched for. It replaces the password, not the second step. */
		const signedInByEmail = (c: Context, user: U, details: Record<string, unknown>) => {
			const out = shutOut(c, user);
			if (out) return out;
			if (enabled(user.id)) {
				onEvent?.(c, { action: 'auth.login_password', actor: user.email, realm, subjectId: user.id, details });
				return c.json({ twoFactor: true, ticket: newTicket(user) });
			}
			failures.clear(user.email);
			onEvent?.(c, { action: 'auth.login', actor: user.email, realm, subjectId: user.id, details });
			return c.json({ ...shown(c, startSession(user.id, c)), user });
		};
		routes.post('/magic-link/confirm', async (c) => {
			if (!links.magic) return c.json({ error: 'not_found' }, 404);
			const body: any = await c.req.json().catch(() => null);
			// only a token the library made: a sign-in code is in the same table, and is not to be guessed at here
			const used = isToken(body?.token) ? links.tokens.consume(body.token, 'magic') : undefined;
			const user = used?.subject === userRealm.subject ? (userById.get(used.subject_id) as U | undefined) : undefined;
			if (!user) return c.json({ error: 'not_found' }, 404);
			return signedInByEmail(c, user, { magicLink: true });
		});

		// A six-digit code by email, for when the link would open in another browser than the one that asked.
		if (links.codes) {
			const codeToken = (email: string, code: string) => `code\n${email}\n${code}`;
			routes.post('/email-code', async (c) => {
				const body: any = await c.req.json().catch(() => null);
				const parsed = v.safeParse(v.object({ email: emailSchema }), body);
				if (!parsed.success) return c.json({ error: 'invalid', issues: v.flatten(parsed.issues).nested }, 400);
				const { email } = parsed.output;
				const ip = normalizeIp(addressOf?.(c));
				const wait = Math.max(perEmail.hit(`code:${email}`), ip ? perAddress.hit(`code:${ip}`) : 0);
				if (wait) return tooMany(c, wait);
				const user = accountByEmail(email);
				if (user) {
					const code = String(randomInt(0, 1_000_000)).padStart(6, '0');
					links.tokens.issue('magic', userRealm.subject, user.id, user.email, 'code', codeToken(user.email, code));
					links.send(user.email, 'Your sign-in code', `Your sign-in code is ${code}. It works once, for 15 minutes. If it was not you, ignore this email.\n`);
				}
				onEvent?.(c, { action: 'auth.link_requested', actor: email, details: { kind: 'code' }, always: true });
				return c.json({ ok: true }, 202);
			});

			// guessing a code is limited like guessing a password: five wrong ones lock the email for 15 minutes
			routes.post('/email-code/confirm', async (c) => {
				const body: any = await c.req.json().catch(() => null);
				const email = typeof body?.email === 'string' ? body.email.trim().toLowerCase().slice(0, 254) : '';
				const code = typeof body?.code === 'string' ? body.code.replace(/\s/g, '') : '';
				const ip = normalizeIp(addressOf?.(c));
				const wait = Math.max(failures.blocked(email), ip ? failuresFrom.blocked(ip) : 0);
				if (wait) return tooMany(c, wait);
				const used = /^\d{6}$/.test(code) ? links.tokens.consume(codeToken(email, code), 'magic') : undefined;
				const user = used?.subject === userRealm.subject ? (userById.get(used.subject_id) as U | undefined) : undefined;
				if (!user) {
					failures.hit(email);
					if (ip) failuresFrom.hit(ip);
					onEvent?.(c, { action: 'auth.login_failed', actor: email, details: { step: 'email_code' }, always: true });
					return c.json({ error: 'invalid_code' }, 401);
				}
				return signedInByEmail(c, user, { emailCode: true });
			});
		}
	}

	/** An admin requires two-factor login and this user hasn't turned it on. */
	// The account page: the sessions that are open, and ending them.
	const sessionList = (userId: string) => (sessionsOfUser.all(userId, new Date().toISOString()) as Record<string, unknown>[]).map(toSession);
	const revokeSession = (id: string, userId?: string) => deleteSessionById.run(id, userId ?? null, userId ?? null).changes > 0;

	routes.get('/sessions', (c) => {
		const current = sessionOf(c);
		if (!current) return c.json({ error: 'unauthorized' }, 401);
		return c.json(sessionList(current.userId).map(({ userId: _owner, ...rest }) => ({ ...rest, current: rest.id === current.id })));
	});

	routes.delete('/sessions', (c) => {
		const user = userOf(c);
		if (!user) return c.json({ error: 'unauthorized' }, 401);
		const denied = notTheUser(c);
		if (denied) return denied;
		revokeOtherSessions(user.id, tokenOf(c));
		onEvent?.(c, { action: 'auth.sessions_revoked', actor: user.email, realm, subjectId: user.id });
		return c.body(null, 204);
	});

	routes.delete('/sessions/:id', (c) => {
		const user = userOf(c);
		const current = sessionOf(c);
		if (!user || !current) return c.json({ error: 'unauthorized' }, 401);
		const id = c.req.param('id');
		// an admin signed in as the user may end that session of their own, and no other
		if (current.impersonatedBy && id !== current.id) return c.json({ error: 'impersonating' }, 403);
		if (!revokeSession(id, user.id)) return c.json({ error: 'not_found' }, 404);
		if (id === current.id) session.end(c);
		onEvent?.(c, { action: 'auth.session_revoked', actor: user.email, realm, subjectId: user.id });
		return c.body(null, 204);
	});

	// A new password while signed in. An account without one, made by a provider, gets its first this way.
	if (passwordLogin) {
		routes.post('/password', async (c) => {
			const user = userOf(c);
			if (!user) return c.json({ error: 'unauthorized' }, 401);
			const body: any = await c.req.json().catch(() => null);
			const parsed = v.safeParse(v.object({ newPassword: passwordSchema }), body);
			if (!parsed.success) return c.json({ error: 'invalid', issues: v.flatten(parsed.issues).nested }, 400);
			const denied = await confirm(c, user, body?.password);
			if (denied) return denied;
			const refusedPassword = await weak(c, parsed.output.newPassword, user.email);
			if (refusedPassword) return refusedPassword;
			const hash = await hashPassword(parsed.output.newPassword);
			const current = userOf(c);
			if (!current || current.id !== user.id) return c.json({ error: 'unauthorized' }, 401);
			setPassword.run(hash, current.id);
			// whoever else was signed in, and any link that was on its way, is out
			revokeOtherSessions(current.id, tokenOf(c));
			links?.tokens.revoke(userRealm.subject, current.id);
			failures.clear(current.email);
			onEvent?.(c, { action: 'auth.password_change', actor: current.email, realm, subjectId: current.id });
			return c.body(null, 204);
		});
	}

	// A new email address: asked with the password, and in force only when the link sent to it is opened.
	if (links && changeEmail) {
		const perEmail = limits('email.account', { max: 5, windowMs: 3_600_000 });
		routes.post('/email', async (c) => {
			const user = userOf(c);
			if (!user) return c.json({ error: 'unauthorized' }, 401);
			const body: any = await c.req.json().catch(() => null);
			const parsed = v.safeParse(v.object({ email: emailSchema }), body);
			if (!parsed.success) return c.json({ error: 'invalid', issues: v.flatten(parsed.issues).nested }, 400);
			const denied = await confirm(c, user, body?.password);
			if (denied) return denied;
			const wait = perEmail.hit(user.id);
			if (wait) return tooMany(c, wait);
			const { email } = parsed.output;
			// the same answer whether or not the address is someone's, so it tells nobody who has an account
			if (!userByEmail.get(email)) {
				const token = links.tokens.issue('verify', userRealm.subject, user.id, email, 'email');
				links.send(email, 'Confirm your new email address', `Open this link to make this the email address of your account. It works once, for 24 hours. If it was not you, ignore this email.\n\n${links.url('email', token)}\n`);
			}
			onEvent?.(c, { action: 'auth.email_change_requested', actor: user.email, realm, subjectId: user.id });
			return c.json({ ok: true }, 202);
		});

		routes.post('/email/confirm', async (c) => {
			const body: any = await c.req.json().catch(() => null);
			const token = body?.token;
			if (!isToken(token) || links.tokens.find(token, 'verify')?.extra !== 'email') return c.json({ error: 'not_found' }, 404);
			const result = inTransaction(db, () => {
				const used = links.tokens.consume(token, 'verify');
				const user = used?.extra === 'email' && used.subject === userRealm.subject ? (userById.get(used.subject_id) as U | undefined) : undefined;
				if (!used || !user) return { error: 'not_found' as const, status: 404 as const };
				if (userByEmail.get(used.email)) return { error: 'email_taken' as const, status: 409 as const };
				setEmail.run(used.email, user.id);
				// a reset or sign-in link sent to the old address must not work for the new one
				links.tokens.revoke(userRealm.subject, user.id);
				return { was: user.email, user: accountById(user.id)! };
			});
			if ('error' in result) return c.json({ error: result.error }, result.status);
			links.send(result.was, 'Your email address was changed', `The email address of your account is now ${result.user.email}. If it was not you, reset your password and get in touch.\n`);
			onEvent?.(c, { action: 'auth.email_change', actor: result.user.email, realm, subjectId: result.user.id, details: { was: result.was } });
			return c.json({ ok: true, user: result.user });
		});
	}

	/** Deletes an account and everything of it the library keeps, in the caller's transaction when there is one. */
	const removeAccount = (userId: string) => {
		const gone = inTransaction(db, () => {
			deleteSessionsOf.run(userId);
			deleteImpersonations.run(userId);
			db.prepare(`DELETE FROM ${userRealm.passkeys} WHERE ${userRealm.idColumn} = ?`).run(userId);
			db.prepare('DELETE FROM identities WHERE owner = ? AND owner_id = ?').run(userRealm.subject, userId);
			db.prepare('DELETE FROM auth_tokens WHERE subject = ? AND subject_id = ?').run(userRealm.subject, userId);
			db.prepare('DELETE FROM invites WHERE user_id = ?').run(userId);
			keys.revokeAll(userId);
			return db.prepare('DELETE FROM users WHERE id = ?').run(userId).changes > 0;
		});
		revokeTickets(userId);
		return gone;
	};

	if (mayDeleteAccount) {
		routes.post('/account/delete', async (c) => {
			const user = userOf(c);
			if (!user) return c.json({ error: 'unauthorized' }, 401);
			const body: any = await c.req.json().catch(() => null);
			const denied = await confirm(c, user, body?.password);
			if (denied) return denied;
			const current = userOf(c);
			if (!current || current.id !== user.id) return c.json({ error: 'unauthorized' }, 401);
			if (!(await mayDeleteAccount(current))) return c.json({ error: 'refused' }, 403);
			removeAccount(current.id);
			session.end(c);
			onEvent?.(c, { action: 'user.delete', actor: current.email, realm, subjectId: current.id });
			return c.body(null, 204);
		});
	}

	// Signing up. With verification nothing is made until the emailed link is opened: the password's hash waits with
	// the token, so an address that was never confirmed never becomes an account.
	if (signUpOn) {
		const perEmail = limits('signup.email', { max: 5, windowMs: 3_600_000 });
		const perAddress = limits('signup.address', { max: 20, windowMs: 3_600_000 });
		const trap = signUpOptions.honeypot ?? 'website';
		const make = (c: Context, email: string, hash: string) => {
			const result = inTransaction(db, () => {
				if (userByEmail.get(email)) return { error: 'email_taken' as const, status: 409 as const };
				const made = createAccount(email, hash, { via: 'signup' });
				if (!made) return { error: 'refused' as const, status: 403 as const };
				return { token: startSession(made.account.id, c), ...made };
			});
			if ('error' in result) return c.json({ error: result.error }, result.status);
			onEvent?.(c, { action: 'user.signup', actor: result.account.email, realm, subjectId: result.account.id, details: result.values });
			return c.json({ ...shown(c, result.token), user: result.account }, 201);
		};

		routes.post('/signup', async (c) => {
			const body: any = await c.req.json().catch(() => null);
			const parsed = v.safeParse(credentials, body);
			if (!parsed.success) return c.json({ error: 'invalid', issues: v.flatten(parsed.issues).nested }, 400);
			// the first account is the owner's, made at /setup: a visitor must not get there first and close it
			if (setupRequired()) return c.json({ error: 'setup_required' }, 409);
			const { email, password } = parsed.output;
			const ip = normalizeIp(addressOf?.(c));
			const wait = Math.max(perEmail.hit(email), ip ? perAddress.hit(ip) : 0);
			if (wait) return tooMany(c, wait);
			// a field people never see was filled: a bot. With verification it is told what everyone is told.
			if (typeof body?.[trap] === 'string' && body[trap] !== '') {
				onEvent?.(c, { action: 'auth.signup_refused', actor: email, details: { honeypot: true }, always: true });
				return verifySignUp ? c.json({ ok: true }, 202) : c.json({ error: 'refused' }, 403);
			}
			const refusedPassword = await weak(c, password, email);
			if (refusedPassword) return refusedPassword;
			// hashed whether or not the address has an account, so both take as long
			const hash = await hashPassword(password);
			if (!verifySignUp) return make(c, email, hash);
			if (!userByEmail.get(email)) {
				// each request has its own link, so a later one for the same address cannot put its password in place of this one
				const token = links!.tokens.issue('verify', userRealm.subject, `signup:${email}:${randomUUID()}`, email, JSON.stringify({ signUp: hash }));
				links!.send(email, 'Confirm your email address', `Open this link to finish making your account. It works once, for 24 hours. If it was not you, ignore this email.\n\n${links!.url('verify', token)}\n`);
			}
			onEvent?.(c, { action: 'auth.signup_requested', actor: email, always: true });
			return c.json({ ok: true }, 202);
		});

		if (verifySignUp) {
			routes.post('/signup/confirm', async (c) => {
				const body: any = await c.req.json().catch(() => null);
				const token = body?.token;
				const waiting = isToken(token) ? links!.tokens.find(token, 'verify') : undefined;
				if (!waiting || !waiting.subject_id.startsWith('signup:')) return c.json({ error: 'not_found' }, 404);
				let hash: unknown;
				try {
					hash = JSON.parse(waiting.extra ?? 'null')?.signUp;
				} catch {}
				if (typeof hash !== 'string') return c.json({ error: 'not_found' }, 404);
				// The password again, so the link alone makes nothing: whoever opens a link they did not ask for
				// cannot make an account that someone else has the password of.
				const wait = failures.blocked(waiting.email);
				if (wait) return tooMany(c, wait);
				if (!(await verifyPassword(typeof body?.password === 'string' ? body.password : '', hash))) {
					failures.hit(waiting.email);
					return c.json({ error: 'invalid_credentials' }, 401);
				}
				if (!links!.tokens.consume(token, 'verify')) return c.json({ error: 'not_found' }, 404);
				failures.clear(waiting.email);
				return make(c, waiting.email, hash);
			});
		}
	}

	// API keys, for programs that call the app in a user's name.
	const userForApiKey = (key: unknown) => {
		const record = keys.verify(key);
		const user = record && !banned(record.userId) ? accountById(record.userId) : undefined;
		return user && record ? { user, key: record } : undefined;
	};

	if (apiKeyRoutes) {
		routes.get('/api-keys', (c) => {
			const user = userOf(c);
			if (!user) return c.json({ error: 'unauthorized' }, 401);
			return c.json(keys.list(user.id).map(({ userId: _owner, ...rest }) => rest));
		});

		routes.post('/api-keys', async (c) => {
			const user = userOf(c);
			if (!user) return c.json({ error: 'unauthorized' }, 401);
			const body: any = await c.req.json().catch(() => null);
			const parsed = v.safeParse(v.object({ name: v.pipe(v.string('Required'), v.trim(), v.minLength(1, 'Required'), v.maxLength(60)), days: v.optional(v.pipe(v.number(), v.integer(), v.minValue(1), v.maxValue(3650))) }), body);
			if (!parsed.success) return c.json({ error: 'invalid', issues: v.flatten(parsed.issues).nested }, 400);
			const denied = await confirm(c, user, body?.password);
			if (denied) return denied;
			const current = userOf(c);
			if (!current || current.id !== user.id) return c.json({ error: 'unauthorized' }, 401);
			const { key, record } = keys.issue(current.id, parsed.output.name, { days: parsed.output.days });
			onEvent?.(c, { action: 'auth.api_key_added', actor: current.email, realm, subjectId: current.id, details: { name: record.name } });
			const { userId: _owner, ...rest } = record;
			return c.json({ ...rest, key }, 201);
		});

		routes.delete('/api-keys/:id', (c) => {
			const user = userOf(c);
			if (!user) return c.json({ error: 'unauthorized' }, 401);
			const denied = notTheUser(c);
			if (denied) return denied;
			if (!keys.revoke(c.req.param('id'), user.id)) return c.json({ error: 'not_found' }, 404);
			onEvent?.(c, { action: 'auth.api_key_removed', actor: user.email, realm, subjectId: user.id });
			return c.body(null, 204);
		});
	}

	// What an admin of the app does to other accounts. Who is an admin is the app's to say, so these are not routes.
	const ban = (userId: string, reason?: string) => {
		const done = setBan.run(new Date().toISOString(), reason ?? null, userId).changes > 0;
		if (done) {
			revokeOtherSessions(userId);
			// and the sessions it began as other users
			deleteImpersonations.run(userId);
		}
		return done;
	};
	const unban = (userId: string) => setBan.run(null, null, userId).changes > 0;
	const impersonate = (c: Context, admin: U, userId: string, { minutes = 60 }: { minutes?: number } = {}) => {
		const user = accountById(userId);
		if (!user || banned(userId)) return null;
		const token = startSession(userId, c, { impersonatedBy: admin.id, minutes });
		onEvent?.(c, { action: 'auth.impersonate', actor: admin.email, realm, subjectId: user.id, details: { minutes } });
		return { token, user, expiresAt: new Date(Date.now() + minutes * 60_000).toISOString() };
	};
	const mustSetUpTwoFactor = (userId: string) => required() && !enabled(userId);

	/** Finishes a sign-in that someone else vouched for, as a provider does: the code step when it is on, else a session. A passkey that checked the person already is two factors, so it skips the code. */
	const signIn = (c: Context, user: U, via: string, skipCode = false) => {
		const out = shutOut(c, user);
		if (out) return out;
		if (enabled(user.id) && !skipCode) {
			onEvent?.(c, { action: 'auth.login_password', actor: user.email, realm, subjectId: user.id, details: { via } });
			return c.json({ twoFactor: true, ticket: newTicket(user) });
		}
		onEvent?.(c, { action: 'auth.login', actor: user.email, realm, subjectId: user.id, details: { via } });
		return c.json({ ...shown(c, startSession(user.id, c)), user });
	};

	/** The user a ticket of the code step is for; undefined when it is unknown or expired, or two-factor login is off. */
	const ticketUser = (ticket: unknown) => {
		const found = tickets.get(hashToken(typeof ticket === 'string' ? ticket : ''));
		const user = found && found.until > Date.now() ? (userById.get(found.userId) as U | undefined) : undefined;
		return user && enabled(user.id) && !banned(user.id) ? user : undefined;
	};

	/** Ends the code step with something done elsewhere, such as a passkey, which asks for the person's PIN or finger. */
	const finishTicket = (c: Context, ticket: string, user: U, via: string) => {
		tickets.delete(hashToken(ticket));
		failures.clear(user.email);
		onEvent?.(c, { action: 'auth.login', actor: user.email, realm, subjectId: user.id, details: { twoFactor: via } });
		return c.json({ ...shown(c, startSession(user.id, c)), user });
	};

	/**
	 * Asks a signed-in user to prove who they are again before something that lets someone sign in later, such as adding a
	 * passkey: their password, under the login's limit, or, for an account with none, a session started in the last 10
	 * minutes. Null when it is proved, else the answer to send.
	 */
	const confirm = async (c: Context, user: U, password: unknown): Promise<Response | null> => {
		const row = db.prepare('SELECT password_hash FROM users WHERE id = ?').get(user.id) as { password_hash: string } | undefined;
		const current = sessionOf(c);
		if (!row || !current || current.userId !== user.id) return c.json({ error: 'unauthorized' }, 401);
		// an admin signed in as the user is not the user
		if (current.impersonatedBy) return c.json({ error: 'impersonating' }, 403);
		if (row.password_hash) {
			const wait = failures.blocked(user.email);
			if (wait) return tooMany(c, wait);
			if (!(await verifyPassword(typeof password === 'string' ? password : '', row.password_hash))) {
				failures.hit(user.email);
				onEvent?.(c, { action: 'auth.login_failed', actor: user.email, details: { step: 'confirm' }, always: true });
				return c.json({ error: 'invalid_credentials' }, 401);
			}
			return null;
		}
		// a session with no start on record is from before the column was there, so it is old
		const age = current.createdAt ? Date.now() - Date.parse(current.createdAt) : Infinity;
		return age > 10 * 60_000 ? c.json({ error: 'sign_in_again' }, 403) : null;
	};

	return {
		routes,
		userForToken,
		userOf,
		tokenOf,
		session,
		mustSetUpTwoFactor,
		signIn,
		ticketUser,
		finishTicket,
		confirm,
		revokeOtherSessions,
		revokeTickets,
		accountById,
		accountByEmail,
		createAccount,
		sessionOf,
		sessions: sessionList,
		revokeSession,
		apiKeys: keys,
		userForApiKey,
		ban,
		unban,
		banned,
		impersonate,
		removeAccount,
	};
}
