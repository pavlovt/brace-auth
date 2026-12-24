import { randomBytes, randomUUID } from 'node:crypto';
import { Hono, type Context } from 'hono';
import * as v from 'valibot';
import { emailSchema, hashPassword, hashToken, lockMinutes, maxFailures, passwordSchema, verifyPassword } from './crypto.ts';
import { userRealm, type Db, type SqlValue } from './db.ts';
import type { Account, AuthEvent, NewAccount } from './events.ts';
import { createInvites } from './invites.ts';
import { createLimiter } from './limits.ts';
import { bearerSession, type SessionTransport } from './session.ts';
import type { createTokens } from './tokens.ts';
import { createTwoFactor } from './two-factor.ts';
import { inTransaction } from './tx.ts';

const sessionDays = 30;
const ticketMinutes = 5;
const tokenFormat = /^[A-Za-z0-9_-]{43}$/;
const isToken = (value: unknown): value is string => typeof value === 'string' && tokenFormat.test(value);
const normalizeIp = (raw: string | null | undefined): string | null => {
	const trimmed = raw?.trim().toLowerCase();
	if (!trimmed) return null;
	return (trimmed.startsWith('::ffff:') ? trimmed.slice(7) : trimmed) || null;
};

const credentials = v.object({ email: emailSchema, password: passwordSchema });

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
	/** Emailed links: the tokens, where the links go, and a way to send. Without it there are none. */
	links?: { tokens: ReturnType<typeof createTokens>; magic: boolean; url: (kind: 'reset' | 'magic', token: string) => string; send: (to: string, subject: string, text: string) => void };
	/** The client's address, for limits. */
	addressOf?: (c: Context) => string | null;
	onEvent?: (c: Context, event: AuthEvent) => void;
	/** How a session's token travels. The default is a bearer token; `cookieSession()` keeps it in an `HttpOnly` cookie. */
	session?: SessionTransport;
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
};

/** Logging in, the first-run setup and accepting invites. */
export function createAuth<U extends Account>(
	db: Db,
	{ me, issuer, columns = [], newAccount, twoFactorRequired, passwordLogin = true, providers, passkeys, status, external, links, addressOf, onEvent, session = bearerSession }: AuthOptions<U>,
): Auth<U> {
	const realm = userRealm.event.realm;
	const selected = ['id', 'email', ...columns];
	/** An account as the app sees it: only the columns it asked for, never the password hash or the secrets. */
	const pick = (row: Record<string, unknown>) => Object.fromEntries(selected.map((name) => [name, row[name]])) as U;
	const countUsers = db.prepare('SELECT count(*) AS n FROM users');
	const userByEmail = db.prepare('SELECT * FROM users WHERE email = ?');
	const setPassword = db.prepare('UPDATE users SET password_hash = ? WHERE id = ?');
	const deleteSessionsOf = db.prepare('DELETE FROM sessions WHERE user_id = ?');
	const deleteOtherSessions = db.prepare('DELETE FROM sessions WHERE user_id = ? AND token_hash != ?');
	const invites = createInvites(db);
	const insertSession = db.prepare('INSERT INTO sessions (token_hash, user_id, expires_at) VALUES (?, ?, ?)');
	const sessionUser = db.prepare(
		`SELECT ${selected.map((name) => `users.${name}`).join(', ')} FROM sessions JOIN users ON users.id = sessions.user_id WHERE token_hash = ? AND expires_at > ?`,
	);
	const deleteSession = db.prepare('DELETE FROM sessions WHERE token_hash = ?');
	const deleteExpired = db.prepare('DELETE FROM sessions WHERE expires_at <= ?');
	const userById = db.prepare(`SELECT ${selected.join(', ')} FROM users WHERE id = ?`);

	const factors = createTwoFactor(db, userRealm);
	const { state: twoFactor, enabled, newBackupCodes, useCode } = factors;
	const required = () => twoFactorRequired?.() ?? false;

	const setupRequired = () => (countUsers.get() as { n: number }).n === 0;

	const startSession = (userId: string) => {
		const token = randomBytes(32).toString('base64url');
		const now = Date.now();
		deleteExpired.run(new Date(now).toISOString());
		insertSession.run(hashToken(token), userId, new Date(now + sessionDays * 86_400_000).toISOString());
		return token;
	};

	/** The user a session token belongs to, or undefined when it is unknown or expired. */
	const userForToken = (token: string): U | undefined => {
		const row = sessionUser.get(hashToken(token), new Date().toISOString()) as Record<string, unknown> | undefined;
		return row && pick(row);
	};

	const tokenOf = (c: Context) => session.read(c);
	const userOf = (c: Context) => {
		const token = tokenOf(c);
		return token ? userForToken(token) : undefined;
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

	// Failed logins per email and per client address, in memory.
	const failures = createLimiter({ max: maxFailures, windowMs: lockMinutes * 60_000 });
	const failuresFrom = createLimiter({ max: 30, windowMs: lockMinutes * 60_000 });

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
			...(links && passwordLogin ? { passwordReset: true, ...(links.magic ? { magicLinks: true } : {}) } : {}),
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
		const run = setupLock.then(async () => {
			if (!setupRequired()) return c.json({ error: 'setup_done' }, 409);
			const hash = await hashPassword(parsed.output.password);
			// Re-check and insert inside BEGIN IMMEDIATE (never held across await) to prevent cross-process TOCTOU.
			const result = inTransaction(db, () => {
				if (!setupRequired()) return { error: 'setup_done' as const, status: 409 as const };
				const made = createAccount(parsed.output.email, hash, { via: 'setup' });
				if (!made) return { error: 'refused' as const, status: 403 as const };
				return { token: startSession(made.account.id), user: made.account };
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
		const email = typeof body?.email === 'string' ? body.email.trim().toLowerCase() : '';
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
		if (enabled(row.id)) {
			// the failures are kept: the right password mustn't buy more guesses at the code
			onEvent?.(c, { action: 'auth.login_password', actor: row.email, realm, subjectId: row.id });
			return c.json({ twoFactor: true, ticket: newTicket(row) });
		}
		failures.clear(email);
		onEvent?.(c, { action: 'auth.login', actor: row.email, realm, subjectId: row.id });
		return c.json({ ...shown(c, startSession(row.id)), user: pick(row) });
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
		if (!ticket || !user || !enabled(user.id)) {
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
		return c.json({ ...shown(c, startSession(user.id)), user });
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
		const user = userOf(c);
		if (!user) return c.json({ error: 'unauthorized' }, 401);
		return c.json({ user, ...me(user), twoFactor: { enabled: enabled(user.id), required: required() } });
	});

	// Setting up two-factor login. These are mounted before the token check of the other routes,
	// so a user who must set it up can still reach them.
	const sessionOf = userOf;

	const otpSetup = (email: string, secret: Buffer) => factors.otpSetup(email, secret, issuer);

	routes.get('/two-factor', (c) => {
		const user = sessionOf(c);
		if (!user) return c.json({ error: 'unauthorized' }, 401);
		const row = twoFactor(user.id);
		if (!row) return c.json({ error: 'unauthorized' }, 401);
		return c.json({
			enabled: !!row.totp_enabled_at,
			enabledAt: row.totp_enabled_at,
			backupCodes: row.backup_codes ? (JSON.parse(row.backup_codes) as string[]).length : 0,
			required: required(),
			setup: row.totp_secret && !row.totp_enabled_at ? otpSetup(user.email, Buffer.from(row.totp_secret, 'base64')) : null,
		});
	});

	routes.post('/two-factor/setup', (c) => {
		const user = sessionOf(c);
		if (!user) return c.json({ error: 'unauthorized' }, 401);
		if (enabled(user.id)) return c.json({ error: 'already_enabled' }, 409);
		const secret = factors.begin(user.id);
		onEvent?.(c, { action: 'auth.two_factor_setup', actor: user.email, realm, subjectId: user.id });
		return c.json(otpSetup(user.email, secret));
	});

	/** A route that changes two-factor login and takes a code, under the same limit as logging in. */
	const withCode = (path: string, action: string, wanted: 'on' | 'off', run: (c: Context, user: U) => Response, confirmFirst = false) =>
		routes.post(path, async (c) => {
			const user = sessionOf(c);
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
			let current = sessionOf(c);
			if (!current || current.id !== user.id) return c.json({ error: 'unauthorized' }, 401);
			const invalidState = checkState(current.id);
			if (invalidState) return invalidState;
			if (confirmFirst) {
				const denied = await confirm(c, current, body?.password);
				if (denied) return denied;
				current = sessionOf(c);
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
		if (!isToken(token) || !invites.find(token)) return c.json({ error: 'not_found' }, 404);
		const hash = await hashPassword(parsed.output.password);
		const result = inTransaction(db, () => {
			// looked up again inside the transaction after hashing, so the same link can't be used twice at once
			const invite = invites.find(token);
			if (!invite) return { error: 'not_found' as const, status: 404 as const };
			let user: U;
			let values: Record<string, SqlValue> | null = null;
			if (invite.userId) {
				user = userById.get(invite.userId) as U;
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
				: { user, values, isReset, session: startSession(user.id) };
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
		const perEmail = createLimiter({ max: 5, windowMs: 3_600_000 });
		const perAddress = createLimiter({ max: 20, windowMs: 3_600_000 });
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
			if (links.tokens.find && links.tokens.find(token, 'reset')?.subject !== userRealm.subject) return c.json({ error: 'not_found' }, 404);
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
				links.tokens.revoke(userRealm.subject, found.id);
				return found;
			});
			if (!user) return c.json({ error: 'not_found' }, 404);
			onEvent?.(c, { action: 'auth.password_reset', actor: user.email, realm, subjectId: user.id });
			// the password only: signing in still takes the login, with the code when it is on
			return c.json({ ok: true });
		});

		routes.post('/magic-link/confirm', async (c) => {
			if (!links.magic) return c.json({ error: 'not_found' }, 404);
			const body: any = await c.req.json().catch(() => null);
			const used = links.tokens.consume(body?.token, 'magic');
			const user = used?.subject === userRealm.subject ? (userById.get(used.subject_id) as U | undefined) : undefined;
			if (!user) return c.json({ error: 'not_found' }, 404);
			// a link replaces the password, not the second step
			if (enabled(user.id)) {
				onEvent?.(c, { action: 'auth.login_password', actor: user.email, realm, subjectId: user.id, details: { magicLink: true } });
				return c.json({ twoFactor: true, ticket: newTicket(user) });
			}
			onEvent?.(c, { action: 'auth.login', actor: user.email, realm, subjectId: user.id, details: { magicLink: true } });
			return c.json({ ...shown(c, startSession(user.id)), user });
		});
	}

	/** An admin requires two-factor login and this user hasn't turned it on. */
	const mustSetUpTwoFactor = (userId: string) => required() && !enabled(userId);

	/** Finishes a sign-in that someone else vouched for, as a provider does: the code step when it is on, else a session. A passkey that checked the person already is two factors, so it skips the code. */
	const signIn = (c: Context, user: U, via: string, skipCode = false) => {
		if (enabled(user.id) && !skipCode) {
			onEvent?.(c, { action: 'auth.login_password', actor: user.email, realm, subjectId: user.id, details: { via } });
			return c.json({ twoFactor: true, ticket: newTicket(user) });
		}
		onEvent?.(c, { action: 'auth.login', actor: user.email, realm, subjectId: user.id, details: { via } });
		return c.json({ ...shown(c, startSession(user.id)), user });
	};

	/** The user a ticket of the code step is for; undefined when it is unknown or expired, or two-factor login is off. */
	const ticketUser = (ticket: unknown) => {
		const found = tickets.get(hashToken(typeof ticket === 'string' ? ticket : ''));
		const user = found && found.until > Date.now() ? (userById.get(found.userId) as U | undefined) : undefined;
		return user && enabled(user.id) ? user : undefined;
	};

	/** Ends the code step with something done elsewhere, such as a passkey, which asks for the person's PIN or finger. */
	const finishTicket = (c: Context, ticket: string, user: U, via: string) => {
		tickets.delete(hashToken(ticket));
		failures.clear(user.email);
		onEvent?.(c, { action: 'auth.login', actor: user.email, realm, subjectId: user.id, details: { twoFactor: via } });
		return c.json({ ...shown(c, startSession(user.id)), user });
	};

	/**
	 * Asks a signed-in user to prove who they are again before something that lets someone sign in later, such as adding a
	 * passkey: their password, under the login's limit, or, for an account with none, a session started in the last 10
	 * minutes. Null when it is proved, else the answer to send.
	 */
	const confirm = async (c: Context, user: U, password: unknown): Promise<Response | null> => {
		const row = db.prepare('SELECT password_hash FROM users WHERE id = ?').get(user.id) as { password_hash: string } | undefined;
		if (!row) return c.json({ error: 'unauthorized' }, 401);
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
		const started = db.prepare('SELECT expires_at FROM sessions WHERE token_hash = ?').get(hashToken(tokenOf(c) ?? '')) as { expires_at: string } | undefined;
		if (!started || Date.parse(started.expires_at) <= Date.now()) return c.json({ error: 'unauthorized' }, 401);
		const age = Date.now() - (Date.parse(started.expires_at) - sessionDays * 86_400_000);
		return age > 10 * 60_000 ? c.json({ error: 'sign_in_again' }, 403) : null;
	};

	return { routes, userForToken, userOf, tokenOf, session, mustSetUpTwoFactor, signIn, ticketUser, finishTicket, confirm, revokeOtherSessions, revokeTickets, accountById, accountByEmail, createAccount };
}
