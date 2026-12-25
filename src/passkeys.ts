// Passkeys (WebAuthn): the bookkeeping around @simplewebauthn/server's checks: challenges, stored credentials, and which
// account a passkey signs in.
import { Hono, type Context } from 'hono';
import { hashToken } from './crypto.ts';
import { bearerSession, type SessionTransport } from './session.ts';
import { open, type Database, type Realm } from './db.ts';
import type { Account, AuthEvent } from './events.ts';
import { memoryLimits, type Limits } from './limits.ts';
import { createTickets } from './tickets.ts';
import { libraryWebAuthn, type StoredPasskey, type WebAuthn } from './webauthn.ts';

/** A stored passkey; the column that names its account depends on the realm. */
type Row = { credential_id: string; public_key: Uint8Array; counter: number; transports: string | null; [column: string]: unknown };

/**
 * Passkeys of users or of visitors: register one while signed in, then sign in with it instead of the password. A passkey that
 * asks for the person's PIN or finger is two factors in one, so signing in with one skips the code of two-factor login.
 * Challenges are kept in the database for 5 minutes and used once.
 */
/** A value at once or later: what the app gives may read its own database either way. */
type Soon<T> = T | Promise<T>;

export function createPasskeys(
	database: Database,
	{
		settings,
		realm,
		webauthn = libraryWebAuthn(),
		personById,
		sessionUser,
		startSession,
		ticketUser,
		finishTicket,
		confirm,
		revokeTickets,
		addressOf,
		onEvent,
		session = bearerSession,
		limits = memoryLimits,
	}: {
		/** `auth.passkeys` or `visitors.passkeys`; without it there are none. */
		settings: { rpId: string; rpName: string; origins: string[] } | undefined;
		realm: Realm;
		webauthn?: WebAuthn;
		/** The account with an id, or undefined when it is gone or disabled. */
		personById: (id: string) => Soon<Account | undefined>;
		sessionUser: (token: string) => Soon<Account | undefined>;
		/** A session for the person, as the login gives. */
		startSession: (c: Context, user: Account, via: string) => Soon<Response>;
		/** The user a ticket of the password step is for, when it can still be used. */
		ticketUser: (ticket: unknown) => Soon<Account | undefined>;
		/** Ends the code step of that ticket and starts the session. */
		finishTicket: (c: Context, ticket: string, user: Account, via: string) => Soon<Response>;
		/** Asks the signed-in person to prove who they are before a passkey is added or removed; null when they have, else the answer. */
		confirm: (c: Context, user: Account, password: unknown) => Promise<Response | null>;
		/** Drops any pending two-factor login tickets of the account when a passkey is removed. */
		revokeTickets?: (userId: string) => Soon<void>;
		addressOf?: (c: Context) => string | null;
		onEvent?: (c: Context, event: AuthEvent) => void;
		/** How a session's token travels: give `auth.session` when `createAuth` has one of its own. */
		session?: SessionTransport;
		/** Where the limits are kept. The default is this process's memory; `databaseLimits(db)` shares them. */
		limits?: Limits;
	},
) {
	const db = open(database);
	const table = realm.passkeys;
	const column = realm.idColumn;
	const routes = new Hono();
	if (!settings) return { routes, enabled: false };
	if (session.refuses) {
		routes.use(async (c, next) => {
			if (session.refuses!(c)) return c.json({ error: 'cross_site' }, 403);
			await next();
		});
	}
	const { rpId, rpName, origins } = settings;

	type Purpose = 'register' | 'login' | 'second';
	const challenges = createTickets(db);
	const kindOf = (purpose: Purpose) => `passkey:${purpose}:${realm.subject}`;
	const remember = (challenge: string, purpose: Purpose, userId: string | null) => challenges.keep(kindOf(purpose), userId, null, 5, challenge);
	/** The challenge a browser's answer was made for, used up here, so an answer works once. */
	const claim = async (response: any, purpose: Purpose) => {
		let challenge = '';
		try {
			challenge = String(JSON.parse(Buffer.from(String(response?.response?.clientDataJSON), 'base64url').toString()).challenge);
		} catch {
			return undefined;
		}
		const found = await challenges.take(kindOf(purpose), challenge);
		return found && { challenge, userId: found.subjectId };
	};

	const byId = db.prepare(`SELECT * FROM ${table} WHERE credential_id = ?`);
	const ofUser = db.prepare(`SELECT credential_id, name, created_at, last_used_at FROM ${table} WHERE ${column} = ? ORDER BY created_at`);
	const idsOfUser = db.prepare(`SELECT credential_id FROM ${table} WHERE ${column} = ?`);
	const insert = db.prepare(`INSERT INTO ${table} (credential_id, ${column}, public_key, counter, transports, name, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)`);
	// only when the counter is still the one that was checked, so one answer cannot be used twice at once
	// Postgres gives a BIGINT as text, and refuses a NUL in an id, which no stored one has
	const stored = async (id: unknown) => {
		const row = String(id).includes('\0') ? undefined : ((await byId.get(String(id))) as Row | undefined);
		return row && ({ ...row, counter: Number(row.counter) } as Row);
	};
	const used = db.prepare(`UPDATE ${table} SET counter = ?, last_used_at = ? WHERE credential_id = ? AND counter = ?`);
	const remove = db.prepare(`DELETE FROM ${table} WHERE credential_id = ? AND ${column} = ?`);
	const deleteOtherSessions = db.prepare(`DELETE FROM ${realm.sessions} WHERE ${column} = ? AND token_hash != ?`);
	const perAddress = limits(`passkey.${realm.subject}`, { max: 30, windowMs: 600_000 });

	const signedIn = async (c: Context) => {
		const token = session.read(c);
		return token ? await sessionUser(token) : undefined;
	};

	routes.post('/passkeys/options', async (c) => {
		const user = await signedIn(c);
		if (!user) return c.json({ error: 'unauthorized' }, 401);
		const exclude = ((await idsOfUser.all(user.id)) as { credential_id: string }[]).map((r) => r.credential_id);
		const options = await webauthn.registrationOptions({ rpId, rpName, userId: user.id, userName: user.email, exclude });
		await remember(options.challenge, 'register', user.id);
		return c.json(options);
	});

	routes.post('/passkeys', async (c) => {
		const user = await signedIn(c);
		if (!user) return c.json({ error: 'unauthorized' }, 401);
		const body: any = await c.req.json().catch(() => null);
		const denied = await confirm(c, user, body?.password);
		if (denied) return denied;
		const confirmed = await signedIn(c);
		if (!confirmed || confirmed.id !== user.id) return c.json({ error: 'unauthorized' }, 401);
		const claimed = await claim(body?.response, 'register');
		if (!claimed || claimed.userId !== user.id) return c.json({ error: 'passkey_failed' }, 400);
		const made = await webauthn.verifyRegistration({ response: body.response, challenge: claimed.challenge, origins, rpId }).catch(() => null);
		if (!made || (await byId.get(made.id))) return c.json({ error: 'passkey_failed' }, 400);
		const current = await signedIn(c);
		if (!current || current.id !== user.id) return c.json({ error: 'unauthorized' }, 401);
		const name = typeof body.name === 'string' && body.name.trim() ? body.name.replaceAll('\0', '').trim().slice(0, 60) : 'Passkey';
		await insert.run(made.id, current.id, made.publicKey, made.counter, JSON.stringify(made.transports), name, new Date().toISOString());
		onEvent?.(c, { action: `${realm.event.prefix}.passkey_added`, actor: current.email, realm: realm.event.realm, subjectId: current.id });
		return c.json({ id: made.id, name }, 201);
	});

	routes.get('/passkeys', async (c) => {
		const user = await signedIn(c);
		if (!user) return c.json({ error: 'unauthorized' }, 401);
		return c.json(await ofUser.all(user.id));
	});

	routes.delete('/passkeys/:id', async (c) => {
		const user = await signedIn(c);
		if (!user) return c.json({ error: 'unauthorized' }, 401);
		const body: any = await c.req.json().catch(() => null);
		const denied = await confirm(c, user, body?.password);
		if (denied) return denied;
		const current = await signedIn(c);
		if (!current || current.id !== user.id) return c.json({ error: 'unauthorized' }, 401);
		if (!(await remove.run(c.req.param('id'), current.id)).changes) return c.json({ error: 'not_found' }, 404);
		await deleteOtherSessions.run(current.id, hashToken(session.read(c) ?? ''));
		await revokeTickets?.(current.id);
		onEvent?.(c, { action: `${realm.event.prefix}.passkey_removed`, actor: current.email, realm: realm.event.realm, subjectId: current.id });
		return c.body(null, 204);
	});

	// signing in: no email asked, so the options say nothing about who has an account
	routes.post('/passkey/options', async (c) => {
		const wait = await perAddress.hit(addressOf?.(c) ?? '');
		if (wait) {
			c.header('Retry-After', String(wait));
			return c.json({ error: 'too_many_attempts', retryAfter: wait }, 429);
		}
		const options = await webauthn.authenticationOptions({ rpId });
		await remember(options.challenge, 'login', null);
		return c.json(options);
	});

	routes.post('/passkey/login', async (c) => {
		const wait = await perAddress.hit(addressOf?.(c) ?? '');
		if (wait) {
			c.header('Retry-After', String(wait));
			return c.json({ error: 'too_many_attempts', retryAfter: wait }, 429);
		}
		const body: any = await c.req.json().catch(() => null);
		const claimed = await claim(body?.response, 'login');
		const row = claimed ? await stored(body.response?.id) : undefined;
		const failed = () => {
			onEvent?.(c, { action: `${realm.event.prefix}.login_failed`, actor: 'passkey', details: { passkey: true }, always: true });
			return c.json({ error: 'passkey_failed' }, 401);
		};
		if (!claimed || !row) return failed();
		const passkey: StoredPasskey = { id: row.credential_id, publicKey: Buffer.from(row.public_key), counter: Number(row.counter), transports: row.transports ? JSON.parse(row.transports) : [] };
		const checked = await webauthn.verifyAuthentication({ response: body.response, challenge: claimed.challenge, origins, rpId, passkey }).catch(() => null);
		// a counter that doesn't go up means the passkey was copied, unless the authenticator has none (it stays 0)
		if (!checked || (row.counter > 0 && checked.counter <= row.counter)) return failed();
		const user = await personById(row[column] as string);
		if (!user) return failed();
		if (!(await used.run(checked.counter, new Date().toISOString(), row.credential_id, row.counter)).changes) return failed();
		return startSession(c, user, 'passkey');
	});

	// the code step of two-factor login, answered with a passkey of the user who gave the password
	const limited = async (c: Context) => {
		const wait = await perAddress.hit(addressOf?.(c) ?? '');
		if (!wait) return undefined;
		c.header('Retry-After', String(wait));
		return c.json({ error: 'too_many_attempts', retryAfter: wait }, 429);
	};

	routes.post('/passkey/second/options', async (c) => {
		const tooMany = await limited(c);
		if (tooMany) return tooMany;
		const body: any = await c.req.json().catch(() => null);
		const user = await ticketUser(body?.ticket);
		if (!user) return c.json({ error: 'login_expired' }, 401);
		const allow = ((await idsOfUser.all(user.id)) as { credential_id: string }[]).map((r) => r.credential_id);
		if (!allow.length) return c.json({ error: 'passkey_failed' }, 401);
		const options = await webauthn.authenticationOptions({ rpId, allow });
		await remember(options.challenge, 'second', user.id);
		return c.json(options);
	});

	routes.post('/passkey/second', async (c) => {
		const tooMany = await limited(c);
		if (tooMany) return tooMany;
		const body: any = await c.req.json().catch(() => null);
		const user = await ticketUser(body?.ticket);
		if (!user) return c.json({ error: 'login_expired' }, 401);
		const claimed = await claim(body?.response, 'second');
		const row = claimed ? await stored(body.response?.id) : undefined;
		// not counted toward the lock on the email: a signature can't be guessed, so only the limit per address applies
		const failed = () => {
			onEvent?.(c, { action: `${realm.event.prefix}.login_failed`, actor: user.email, details: { step: 'passkey' }, always: true });
			return c.json({ error: 'passkey_failed' }, 401);
		};
		if (!claimed || !row || claimed.userId !== user.id || row[column] !== user.id) return failed();
		const passkey: StoredPasskey = { id: row.credential_id, publicKey: Buffer.from(row.public_key), counter: Number(row.counter), transports: row.transports ? JSON.parse(row.transports) : [] };
		const checked = await webauthn.verifyAuthentication({ response: body.response, challenge: claimed.challenge, origins, rpId, passkey }).catch(() => null);
		if (!checked || (row.counter > 0 && checked.counter <= row.counter)) return failed();
		if (!(await used.run(checked.counter, new Date().toISOString(), row.credential_id, row.counter)).changes) return failed();
		return finishTicket(c, body.ticket, user, 'passkey');
	});

	return { routes, enabled: true };
}
