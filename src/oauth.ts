// Sign in with Google, Microsoft, GitHub, Apple or an OIDC provider. The protocol itself (PKCE, state and nonce
// checks, ID token signatures) is done by `oauth4webapi` (see providers.ts); what is here is the flow's bookkeeping and
// matching an identity to an account.
import { createHash, randomBytes } from 'node:crypto';
import { Hono, type Context } from 'hono';
import type { createAuth } from './auth.ts';
import { hashToken } from './crypto.ts';
import { bearerSession } from './session.ts';
import { lock, open, userRealm, type Database } from './db.ts';
import type { Account, AuthEvent } from './events.ts';
import { labelOf, libraryClient, type Identity, type OAuthClient, type Provider } from './providers.ts';

/** A flow that was started and not yet answered, as kept in `auth_flows`. */
export type FlowRow = { provider: string; audience: string; code_verifier: string; nonce: string; binding_hash: string; owner_id: string | null; return_to: string | null };

/**
 * The routes of signing in through providers: `start` makes the flow and the address to send the browser to,
 * `finish` checks what came back. The flow is kept for 10 minutes, used once, and tied to the browser that
 * began it by a value the app keeps in a cookie, so a link someone else started can't sign you in as them.
 */
export function createOAuth<U extends Account>(
	database: Database,
	{
		auth,
		providers,
		urls,
		client = libraryClient(),
		onEvent,
		onError,
	}: {
		/** What the login router gives: sessions, confirmation, and the accounts a provider's identity is matched to. */
		auth: Pick<ReturnType<typeof createAuth<U>>, 'userForToken' | 'signIn' | 'accountById' | 'accountByEmail' | 'createAccount' | 'confirm'> &
			Partial<Pick<ReturnType<typeof createAuth<U>>, 'revokeOtherSessions' | 'session' | 'sessionOf'>>;
		/** The providers, by their name in URLs, such as `google`. */
		providers: Record<string, Provider>;
		/**
		 * Where the provider sends the person back to: `page` is the app's page that finishes the sign-in, and `api` is
		 * this router's own callback, which Apple posts to. Without it there is no sign-in through providers.
		 */
		urls?: { page: (name: string) => string; api: (name: string) => string };
		client?: OAuthClient;
		onEvent?: (c: Context, event: AuthEvent) => void;
		/** Told when the provider fails or can't be reached; the message ends with a colon. */
		onError?: (message: string, error: unknown) => void;
	},
) {
	const db = open(database);
	const routes = new Hono();
	const realm = userRealm.event.realm;
	const session = auth.session ?? bearerSession;
	if (session.refuses) {
		routes.use(async (c, next) => {
			// Apple posts its answer from its own site, with the state that ties it to the browser that began
			if (!c.req.path.endsWith('/callback') && session.refuses!(c)) return c.json({ error: 'cross_site' }, 403);
			await next();
		});
	}

	const insertFlow = db.prepare(
		'INSERT INTO auth_flows (state_hash, provider, audience, code_verifier, nonce, binding_hash, owner_id, return_to, expires_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)',
	);
	const findFlow = db.prepare('SELECT provider, audience, code_verifier, nonce, binding_hash, owner_id, return_to FROM auth_flows WHERE state_hash = ? AND expires_at > ?');
	const useFlow = db.prepare('DELETE FROM auth_flows WHERE state_hash = ? AND expires_at > ?');
	const pruneFlows = db.prepare('DELETE FROM auth_flows WHERE expires_at <= ?');
	const identityOf = db.prepare('SELECT owner_id FROM identities WHERE provider = ? AND subject = ? AND owner = ?');
	const dropIdentity = db.prepare('DELETE FROM identities WHERE provider = ? AND subject = ? AND owner = ?');
	const insertIdentity = db.prepare('INSERT INTO identities (provider, subject, owner, owner_id, email, created_at) VALUES (?, ?, ?, ?, ?, ?)');
	/** Ties a provider's identity to an account, in place of whichever account it was tied to. */
	const addIdentity = (provider: string, subject: string, owner: string, ownerId: string, email: string | null) =>
		db.transaction(async () => {
			await dropIdentity.run(provider, subject, owner);
			await insertIdentity.run(provider, subject, owner, ownerId, email, new Date().toISOString());
		});
	const identitiesOf = db.prepare(`SELECT provider, email, created_at FROM identities WHERE owner = '${userRealm.subject}' AND owner_id = ? ORDER BY provider`);
	const removeIdentity = db.prepare(`DELETE FROM identities WHERE provider = ? AND owner = '${userRealm.subject}' AND owner_id = ?`);
	const passwordHashOf = db.prepare(`SELECT password_hash FROM ${userRealm.accounts} WHERE id = ?`);
	const deleteOtherSessions = db.prepare(`DELETE FROM ${userRealm.sessions} WHERE ${userRealm.idColumn} = ? AND token_hash != ?`);

	/** The address the provider sends the person back to for the app's own users. Apple's goes through the API, as it posts. */
	const redirectUri = (name: string) => (providers[name].type === 'apple' ? urls!.api(name) : urls!.page(name));

	const flows = {
		/** Makes a flow, kept for 10 minutes, and the address to send the browser to. The binding is for whoever keeps it for the browser. */
		async begin(name: string, { audience, owner, returnTo, redirectUri }: { audience: string; owner: string | null; returnTo: string | null; redirectUri: string }) {
			const flow = {
				state: randomBytes(24).toString('base64url'),
				nonce: randomBytes(24).toString('base64url'),
				verifier: randomBytes(32).toString('base64url'),
			};
			const binding = randomBytes(24).toString('base64url');
			const now = Date.now();
			await pruneFlows.run(new Date(now).toISOString());
			await insertFlow.run(hashToken(flow.state), name, audience, flow.verifier, flow.nonce, hashToken(binding), owner, returnTo, new Date(now + 600_000).toISOString());
			const challenge = createHash('sha256').update(flow.verifier).digest('base64url');
			return { url: await client.authorizationUrl(providers[name], { ...flow, redirectUri, challenge }), binding };
		},
		/** Uses a flow up, by the `state` the provider sent back; undefined when it is unknown, used or expired. */
		async take(state: string): Promise<FlowRow | undefined> {
			const hash = hashToken(state);
			const now = new Date().toISOString();
			const flow = (await findFlow.get(hash, now)) as FlowRow | undefined;
			// of two that read it at once, only the one whose delete took the row has it
			return flow && (await useFlow.run(hash, now)).changes > 0 ? flow : undefined;
		},
	};

	const sessionOf = async (c: Context) => {
		const token = session.read(c);
		return token ? await auth.userForToken(token) : undefined;
	};

	routes.post('/oauth/:provider/start', async (c) => {
		const name = c.req.param('provider');
		const provider = providers[name];
		if (!provider || !urls) return c.json({ error: 'not_found' }, 404);
		const body: any = await c.req.json().catch(() => null);
		let owner: string | null = null;
		if (body?.link === true) {
			const user = await sessionOf(c);
			if (!user) return c.json({ error: 'unauthorized' }, 401);
			// a linked provider is a way in that stays: not for an admin who is signed in as the user
			if ((await auth.sessionOf?.(c))?.impersonatedBy) return c.json({ error: 'impersonating' }, 403);
			owner = user.id;
		}
		try {
			return c.json(await flows.begin(name, { audience: userRealm.subject, owner, returnTo: null, redirectUri: redirectUri(name) }));
		} catch (e) {
			onError?.('sign-in through a provider could not be started:', e);
			return c.json({ error: 'oauth_unavailable' }, 502);
		}
	});

	/** Apple posts its answer to the API; the browser is sent on to the app's page, which holds the cookie. */
	routes.post('/oauth/:provider/callback', async (c) => {
		const name = c.req.param('provider');
		if (providers[name]?.type !== 'apple' || !urls) return c.json({ error: 'not_found' }, 404);
		const form: Record<string, unknown> = await c.req.parseBody().catch(() => ({}));
		const target = new URL(urls.page(name));
		for (const key of ['code', 'state', 'error']) if (typeof form[key] === 'string') target.searchParams.set(key, form[key]);
		return c.redirect(target.href, 303);
	});

	routes.post('/oauth/:provider/finish', async (c) => {
		const name = c.req.param('provider');
		const provider = providers[name];
		if (!provider || !urls) return c.json({ error: 'not_found' }, 404);
		const body: any = await c.req.json().catch(() => null);
		let callbackUrl: URL;
		try {
			callbackUrl = new URL(String(body?.callbackUrl));
		} catch {
			return c.json({ error: 'invalid' }, 400);
		}
		const state = callbackUrl.searchParams.get('state') ?? '';
		// used up here, so an answer works once, whatever happens next
		const flow = await flows.take(state);
		const binding = typeof body?.binding === 'string' ? body.binding : '';
		if (!flow || flow.audience !== userRealm.subject || flow.provider !== name || flow.binding_hash !== hashToken(binding)) return c.json({ error: 'oauth_failed' }, 400);
		let who: Identity;
		try {
			who = await client.complete(provider, { redirectUri: redirectUri(name), state, nonce: flow.nonce, verifier: flow.code_verifier, callbackUrl });
		} catch (e) {
			onError?.(`sign-in through ${name} failed:`, e);
			return c.json({ error: 'oauth_failed' }, 400);
		}

		// linking to the account that began the flow
		if (flow.owner_id) {
			const owner = await auth.accountById(flow.owner_id);
			const taken = (await identityOf.get(name, who.subject, userRealm.subject)) as { owner_id: string } | undefined;
			if (!owner || (taken && taken.owner_id !== owner.id)) return c.json({ error: 'oauth_failed' }, 400);
			await addIdentity(name, who.subject, userRealm.subject, owner.id, who.email ?? null);
			onEvent?.(c, { action: 'auth.identity_linked', actor: owner.email, realm, subjectId: owner.id, details: { provider: name } });
			return c.json({ linked: true });
		}

		// by the provider's own id first; by email only when the provider vouches for it
		const known = (await identityOf.get(name, who.subject, userRealm.subject)) as { owner_id: string } | undefined;
		let user = known ? await auth.accountById(known.owner_id) : undefined;
		// Microsoft's email claim is whatever the account says, so it is proof only for a tenant you control
		const vouched = !!who.email && (who.emailVerified || (provider.type === 'microsoft' && !!provider.trustEmail));
		if (!user && who.email && vouched) user = await auth.accountByEmail(who.email);
		if (!user) {
			const made = who.email && vouched ? await auth.createAccount(who.email, '', { via: 'provider', provider: name }) : null;
			if (!made) {
				onEvent?.(c, { action: 'auth.login_failed', actor: who.email ?? name, details: { provider: name, reason: 'no_account' }, always: true });
				return c.json({ error: 'no_account' }, 403);
			}
			user = made.account;
			onEvent?.(c, { action: 'user.join', actor: user.email, realm, subjectId: user.id, details: { ...made.values, provider: name } });
		}
		await addIdentity(name, who.subject, userRealm.subject, user.id, who.email ?? null);
		return auth.signIn(c, user, name);
	});

	// the account page: which providers this user has linked
	routes.get('/identities', async (c) => {
		const user = await sessionOf(c);
		if (!user) return c.json({ error: 'unauthorized' }, 401);
		return c.json(await identitiesOf.all(user.id));
	});
	routes.delete('/identities/:provider', async (c) => {
		const user = await sessionOf(c);
		if (!user) return c.json({ error: 'unauthorized' }, 401);
		const body: any = await c.req.json().catch(() => null);
		const denied = await auth.confirm(c, user, body?.password);
		if (denied) return denied;
		const provider = c.req.param('provider').replaceAll('\0', '');
		const token = session.read(c) ?? '';
		const result = await db.transaction(async () => {
			const current = await sessionOf(c);
			if (!current || current.id !== user.id) return { error: 'unauthorized' as const, status: 401 as const };
			// one at a time for an account: on Postgres and MySQL two removals at once would each see the other's provider
			await lock(db, `identities:${current.id}`);
			// a user made by a provider has no password: the last provider is the only way in
			const hash = (await passwordHashOf.get(current.id)) as { password_hash: string } | undefined;
			if (!hash) return { error: 'unauthorized' as const, status: 401 as const };
			if (!hash.password_hash && (await identitiesOf.all(current.id)).length <= 1) return { error: 'last_sign_in' as const, status: 409 as const };
			const unlinked = (await removeIdentity.run(provider, current.id)).changes > 0;
			if (unlinked) {
				if (auth.revokeOtherSessions) await auth.revokeOtherSessions(current.id, token);
				else await deleteOtherSessions.run(current.id, hashToken(token));
			}
			return { unlinked, current };
		});
		if ('error' in result) return c.json({ error: result.error }, result.status);
		if (result.unlinked) {
			onEvent?.(c, { action: 'auth.identity_unlinked', actor: result.current.email, realm, subjectId: result.current.id, details: { provider } });
		}
		return c.body(null, 204);
	});

	return {
		routes,
		/** For the login page. */
		list: () => Object.entries(providers).map(([name, provider]) => ({ name, label: labelOf(name, provider) })),
		flows,
		client,
	};
}
