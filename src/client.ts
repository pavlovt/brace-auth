// Typed calls to the routes, for a browser app or another server. It imports nothing: only `fetch` is needed.

/** An account as the routes give it: the id, the email and the app's own columns. */
export type ClientUser = { id: string; email: string };

/** A sign-in that is done: the user, and the token unless the session is in a cookie. */
export type Started<U> = { user: U; token?: string };
/** A sign-in that still needs the second step. */
export type NeedsCode = { twoFactor: true; ticket: string };
export type SignInResult<U> = Started<U> | NeedsCode;

export type Me<U> = { user: U; twoFactor: { enabled: boolean; required: boolean }; impersonatedBy?: string; outside?: boolean } & Record<string, unknown>;
export type Status = {
	setupRequired: boolean;
	providers?: { name: string; label: string }[];
	passkeys?: boolean;
	passwordReset?: boolean;
	magicLinks?: boolean;
	emailCodes?: boolean;
	signUp?: boolean;
	outside?: boolean;
	passwordLogin?: boolean;
} & Record<string, unknown>;
export type OtpSetup = { secret: string; uri: string; qr: string | null };
export type TwoFactorState = { enabled: boolean; enabledAt: string | null; backupCodes: number; required: boolean; setup: OtpSetup | null };
export type ClientSession = {
	id: string;
	createdAt: string | null;
	lastUsedAt: string | null;
	expiresAt: string;
	userAgent: string | null;
	address: string | null;
	impersonatedBy: string | null;
	current: boolean;
};
export type ClientApiKey = { id: string; name: string; hint: string; data: Record<string, unknown>; createdAt: string; lastUsedAt: string | null; expiresAt: string | null };
export type ClientPasskey = { credential_id: string; name: string; created_at: string; last_used_at: string | null };
export type ClientIdentity = { provider: string; email: string | null; created_at: string };

/** A route answered with a failure. `code` is the `error` of the answer, such as `invalid_credentials`. */
export class AuthError extends Error {
	constructor(
		readonly status: number,
		readonly code: string,
		/** The whole answer, such as the `issues` of `invalid`. */
		readonly body: Record<string, unknown>,
	) {
		super(code);
		this.name = 'AuthError';
	}
	/** Seconds to wait, when the answer is `too_many_attempts`. */
	get retryAfter(): number | undefined {
		return typeof this.body.retryAfter === 'number' ? this.body.retryAfter : undefined;
	}
	/** What is wrong with each field, when the answer is `invalid`. */
	get issues(): Record<string, string[]> | undefined {
		return this.body.issues as Record<string, string[]> | undefined;
	}
}

/** Where the client keeps the session token between calls. */
export type TokenStore = { get(): string | null | undefined; set(token: string | null): void };

export type ClientOptions = {
	/** Where the routes are mounted, such as `/auth` or `https://api.example.com/auth`. */
	baseUrl: string;
	fetch?: typeof fetch;
	/**
	 * Where the token is kept. The default keeps it in memory, so it is gone when the page reloads. With cookie
	 * sessions no token is ever given, and this is not used.
	 */
	token?: TokenStore;
	/** Passed to `fetch`. Give `include` when the routes are on another origin and the session is in a cookie. */
	credentials?: RequestCredentials;
};

/** `true` when a sign-in still needs the second step. */
export const needsCode = <U>(result: SignInResult<U>): result is NeedsCode => 'twoFactor' in result;

/** The calls, grouped as the routes are. Each gives the answer's body, or throws an `AuthError`. */
export function createClient<U extends ClientUser = ClientUser>({ baseUrl, fetch: request = fetch, token: store, credentials }: ClientOptions) {
	let kept: string | null = null;
	const tokens: TokenStore = store ?? { get: () => kept, set: (token) => void (kept = token) };
	const base = baseUrl.replace(/\/$/, '');

	const call = async <T>(method: string, path: string, body?: unknown): Promise<T> => {
		const token = tokens.get();
		const answer = await request(`${base}${path}`, {
			method,
			headers: { ...(body === undefined ? {} : { 'content-type': 'application/json' }), ...(token ? { authorization: `Bearer ${token}` } : {}) },
			body: body === undefined ? undefined : JSON.stringify(body),
			...(credentials ? { credentials } : {}),
		});
		const data = answer.status === 204 ? undefined : await answer.json().catch(() => undefined);
		if (!answer.ok) throw new AuthError(answer.status, typeof data?.error === 'string' ? data.error : `http_${answer.status}`, data ?? {});
		return data as T;
	};
	/** Keeps the token of a sign-in that is done. */
	const started = async <T extends object>(result: Promise<T>): Promise<T> => {
		const answer = await result;
		if ('token' in answer && typeof answer.token === 'string') tokens.set(answer.token);
		return answer;
	};
	const post = <T>(path: string, body?: unknown) => call<T>('POST', path, body ?? {});
	const id = encodeURIComponent;

	return {
		/** The token in use, for an app that stores it itself. */
		token: tokens,
		status: () => call<Status>('GET', '/status'),
		setup: (email: string, password: string) => started(post<Started<U>>('/setup', { email, password })),
		login: (email: string, password: string) => started(post<SignInResult<U>>('/login', { email, password })),
		/** The second step, with a code from the app or a backup code. */
		loginCode: (ticket: string, code: string) => started(post<Started<U>>('/login/code', { ticket, code })),
		async logout() {
			await post<void>('/logout');
			tokens.set(null);
		},
		me: () => call<Me<U>>('GET', '/me'),
		signUp: {
			/** With verification the answer is `{ ok }` and an email is sent; without it the account is made at once. */
			request: (email: string, password: string, extra: Record<string, unknown> = {}) => started(post<Started<U> | { ok: true }>('/signup', { ...extra, email, password })),
			/** The token of the emailed link, and the password the sign-up was made with. */
			confirm: (token: string, password: string) => started(post<Started<U>>('/signup/confirm', { token, password })),
		},
		twoFactor: {
			state: () => call<TwoFactorState>('GET', '/two-factor'),
			setup: () => post<OtpSetup>('/two-factor/setup'),
			enable: (code: string, password?: string) => post<{ backupCodes: string[] }>('/two-factor/enable', { code, password }),
			backupCodes: (code: string) => post<{ backupCodes: string[] }>('/two-factor/backup-codes', { code }),
			disable: (code: string, password?: string) => post<void>('/two-factor/disable', { code, password }),
		},
		invite: {
			get: (token: string) => call<{ email: string; reset: boolean } & Record<string, unknown>>('GET', `/invite/${id(token)}`),
			accept: (token: string, password: string) => started(post<SignInResult<U>>(`/invite/${id(token)}`, { password })),
		},
		passwordReset: {
			request: (email: string) => post<{ ok: true }>('/password-reset', { email }),
			confirm: (token: string, password: string) => post<{ ok: true }>('/password-reset/confirm', { token, password }),
		},
		magicLink: {
			request: (email: string) => post<{ ok: true }>('/magic-link', { email }),
			confirm: (token: string) => started(post<SignInResult<U>>('/magic-link/confirm', { token })),
		},
		emailCode: {
			request: (email: string) => post<{ ok: true }>('/email-code', { email }),
			confirm: (email: string, code: string) => started(post<SignInResult<U>>('/email-code/confirm', { email, code })),
		},
		account: {
			/** `password` is the current one; an account without a password leaves it out. */
			changePassword: (newPassword: string, password?: string) => post<void>('/password', { password, newPassword }),
			changeEmail: (email: string, password?: string) => post<{ ok: true }>('/email', { email, password }),
			confirmEmail: (token: string) => post<{ ok: true; user: U }>('/email/confirm', { token }),
			async delete(password?: string) {
				await post<void>('/account/delete', { password });
				tokens.set(null);
			},
		},
		sessions: {
			list: () => call<ClientSession[]>('GET', '/sessions'),
			revoke: (sessionId: string) => call<void>('DELETE', `/sessions/${id(sessionId)}`),
			revokeOthers: () => call<void>('DELETE', '/sessions'),
		},
		apiKeys: {
			list: () => call<ClientApiKey[]>('GET', '/api-keys'),
			/** `key` in the answer is the key itself, given this once. */
			create: (name: string, options: { password?: string; days?: number } = {}) => post<ClientApiKey & { key: string }>('/api-keys', { name, ...options }),
			revoke: (keyId: string) => call<void>('DELETE', `/api-keys/${id(keyId)}`),
		},
		passkeys: {
			/** Options for `navigator.credentials.create()`. */
			registrationOptions: () => post<Record<string, unknown>>('/passkeys/options'),
			register: (response: unknown, options: { name?: string; password?: string } = {}) => post<{ id: string; name: string }>('/passkeys', { response, ...options }),
			list: () => call<ClientPasskey[]>('GET', '/passkeys'),
			remove: (credentialId: string, password?: string) => call<void>('DELETE', `/passkeys/${id(credentialId)}`, { password }),
			/** Options for `navigator.credentials.get()`. */
			loginOptions: () => post<Record<string, unknown>>('/passkey/options'),
			login: (response: unknown) => started(post<SignInResult<U>>('/passkey/login', { response })),
			secondOptions: (ticket: string) => post<Record<string, unknown>>('/passkey/second/options', { ticket }),
			second: (ticket: string, response: unknown) => started(post<Started<U>>('/passkey/second', { ticket, response })),
		},
		providers: {
			/** The address to send the browser to, and the binding to keep for `finish`. `link` adds the provider to the signed-in account. */
			start: (provider: string, options: { link?: boolean } = {}) => post<{ url: string; binding: string }>(`/oauth/${id(provider)}/start`, options),
			finish: (provider: string, callbackUrl: string, binding: string) => started(post<SignInResult<U> | { linked: true }>(`/oauth/${id(provider)}/finish`, { callbackUrl, binding })),
			identities: () => call<ClientIdentity[]>('GET', '/identities'),
			unlink: (provider: string, password?: string) => call<void>('DELETE', `/identities/${id(provider)}`, { password }),
		},
	};
}

export type AuthClient<U extends ClientUser = ClientUser> = ReturnType<typeof createClient<U>>;
