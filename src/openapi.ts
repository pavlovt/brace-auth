/** Which routes an app has, so the fragment lists those and no others. They mirror the options of the routers. */
export type OpenApiOptions = {
	/** Where the routers are mounted. Default `/auth`. */
	prefix?: string;
	/** The tag every operation gets. Default `Auth`. */
	tag?: string;
	/** `passwordLogin` of `createAuth`. Default true. */
	passwordLogin?: boolean;
	/** `links` is given, and whether it has `magic` and `codes`. */
	links?: boolean | { magic?: boolean; codes?: boolean };
	/** `signUp` of `createAuth`; `verify` as there. */
	signUp?: boolean | { verify?: boolean };
	/** `changeEmail` of `createAuth`. */
	changeEmail?: boolean;
	deleteAccount?: boolean;
	apiKeys?: boolean;
	/** `createPasskeys` is mounted. */
	passkeys?: boolean;
	/** `createOAuth` is mounted. */
	providers?: boolean;
	/** The name of the session cookie, with `cookieSession()`. Without it the fragment describes a bearer token. */
	cookie?: string;
};

type Schema = Record<string, unknown>;
type Operation = {
	method: 'get' | 'post' | 'delete';
	path: string;
	summary: string;
	/** Needs a session. */
	session?: boolean;
	body?: Record<string, Schema>;
	/** The names of `body` that may be left out. */
	optional?: string[];
	/** The status and the schema of the answer when it works; null for no body. */
	ok: [number, Schema | null];
	/** The statuses of the failures it can answer with, besides 400. */
	fails?: number[];
};

const string = { type: 'string' };
const email = { type: 'string', format: 'email' };
const password = { type: 'string', minLength: 8, maxLength: 200 };
const ref = (name: string) => ({ $ref: `#/components/schemas/${name}` });
const done = { type: 'object', properties: { ok: { type: 'boolean' } }, required: ['ok'] };
const loose = { type: 'object', additionalProperties: true };

/**
 * The routes as a fragment of an OpenAPI 3.1 document: `paths`, and the `components` they point to. Merge it into
 * the app's own document. `AuthUser` is `{ id, email }`; an app that has `columns` adds them to that schema.
 */
export function openApi({ prefix = '/auth', tag = 'Auth', passwordLogin = true, links = false, signUp = false, changeEmail = false, deleteAccount = false, apiKeys = false, passkeys = false, providers = false, cookie }: OpenApiOptions = {}) {
	const magic = typeof links === 'object' ? !!links.magic : false;
	const codes = typeof links === 'object' ? !!links.codes : false;
	const verify = typeof signUp === 'object' ? (signUp.verify ?? !!links) : !!links;
	const signIn = ref('AuthSignIn');
	const operations: Operation[] = [
		{ method: 'get', path: '/status', summary: 'What the login page offers', ok: [200, loose] },
		{ method: 'post', path: '/logout', summary: 'End the session', ok: [204, null] },
		{ method: 'get', path: '/me', summary: 'The signed-in user', session: true, ok: [200, ref('AuthMe')] },
		{ method: 'get', path: '/two-factor', summary: 'The state of two-factor login', session: true, ok: [200, loose] },
		{ method: 'post', path: '/two-factor/setup', summary: 'Start setting up an authenticator app', session: true, ok: [200, ref('AuthOtpSetup')], fails: [409] },
		{ method: 'post', path: '/two-factor/enable', summary: 'Turn two-factor login on', session: true, body: { code: string, password: string }, optional: ['password'], ok: [200, ref('AuthBackupCodes')], fails: [403, 409, 429] },
		{ method: 'post', path: '/two-factor/backup-codes', summary: 'New backup codes', session: true, body: { code: string }, ok: [200, ref('AuthBackupCodes')], fails: [409, 429] },
		{ method: 'post', path: '/two-factor/disable', summary: 'Turn two-factor login off', session: true, body: { code: string, password: string }, optional: ['password'], ok: [204, null], fails: [403, 409, 429] },
		{ method: 'get', path: '/invite/{token}', summary: 'Who an invite is for', ok: [200, loose], fails: [404] },
		{ method: 'get', path: '/sessions', summary: 'The open sessions of the user', session: true, ok: [200, { type: 'array', items: ref('AuthSession') }] },
		{ method: 'delete', path: '/sessions', summary: 'End every other session', session: true, ok: [204, null] },
		{ method: 'delete', path: '/sessions/{id}', summary: 'End one session', session: true, ok: [204, null], fails: [404] },
	];
	if (passwordLogin) {
		operations.push(
			{ method: 'post', path: '/setup', summary: 'Make the first account', body: { email, password }, ok: [201, ref('AuthStarted')], fails: [403, 409] },
			{ method: 'post', path: '/login', summary: 'Sign in with a password', body: { email, password: string }, ok: [200, signIn], fails: [401, 403, 429] },
			{ method: 'post', path: '/login/code', summary: 'The second step: a code from the app, or a backup code', body: { ticket: string, code: string }, ok: [200, ref('AuthStarted')], fails: [401, 429] },
			{ method: 'post', path: '/invite/{token}', summary: 'Accept an invite, or set a new password with a reset link', body: { password }, ok: [201, signIn], fails: [403, 404, 409] },
			{ method: 'post', path: '/password', summary: 'Change the password', session: true, body: { password: string, newPassword: password }, optional: ['password'], ok: [204, null], fails: [403, 429] },
		);
	}
	if (links && changeEmail) {
		operations.push(
			{ method: 'post', path: '/email', summary: 'Ask to change the email address; a link goes to the new one', session: true, body: { email, password: string }, optional: ['password'], ok: [202, done], fails: [403, 429] },
			{ method: 'post', path: '/email/confirm', summary: 'Confirm the new email address', body: { token: string }, ok: [200, { type: 'object', properties: { ok: { type: 'boolean' }, user: ref('AuthUser') }, required: ['ok', 'user'] }], fails: [404, 409] },
		);
	}
	if (links && passwordLogin) {
		operations.push(
			{ method: 'post', path: '/password-reset', summary: 'Ask for a reset link', body: { email }, ok: [202, done], fails: [429] },
			{ method: 'post', path: '/password-reset/confirm', summary: 'Set a new password with a reset link', body: { token: string, password }, ok: [200, done], fails: [404] },
		);
		if (magic) {
			operations.push(
				{ method: 'post', path: '/magic-link', summary: 'Ask for a sign-in link', body: { email }, ok: [202, done], fails: [429] },
				{ method: 'post', path: '/magic-link/confirm', summary: 'Sign in with a link', body: { token: string }, ok: [200, signIn], fails: [403, 404] },
			);
		}
		if (codes) {
			operations.push(
				{ method: 'post', path: '/email-code', summary: 'Ask for a sign-in code by email', body: { email }, ok: [202, done], fails: [429] },
				{ method: 'post', path: '/email-code/confirm', summary: 'Sign in with the code', body: { email, code: string }, ok: [200, signIn], fails: [401, 403, 429] },
			);
		}
	}
	if (signUp && passwordLogin) {
		operations.push({ method: 'post', path: '/signup', summary: 'Make an account', body: { email, password }, ok: verify ? [202, done] : [201, ref('AuthStarted')], fails: verify ? [409, 429] : [403, 409, 429] });
		if (verify) operations.push({ method: 'post', path: '/signup/confirm', summary: 'Finish making the account with the emailed link', body: { token: string, password: string }, ok: [201, ref('AuthStarted')], fails: [401, 403, 404, 409, 429] });
	}
	if (deleteAccount) operations.push({ method: 'post', path: '/account/delete', summary: 'Delete the account', session: true, body: { password: string }, optional: ['password'], ok: [204, null], fails: [403, 429] });
	if (apiKeys) {
		operations.push(
			{ method: 'get', path: '/api-keys', summary: 'The API keys of the user', session: true, ok: [200, { type: 'array', items: ref('AuthApiKey') }] },
			{ method: 'post', path: '/api-keys', summary: 'Make an API key; it is shown this once', session: true, body: { name: { type: 'string', maxLength: 60 }, password: string, days: { type: 'integer', minimum: 1, maximum: 3650 } }, optional: ['password', 'days'], ok: [201, { allOf: [ref('AuthApiKey'), { type: 'object', properties: { key: string }, required: ['key'] }] }], fails: [403, 429] },
			{ method: 'delete', path: '/api-keys/{id}', summary: 'Take an API key back', session: true, ok: [204, null], fails: [404] },
		);
	}
	if (passkeys) {
		operations.push(
			{ method: 'post', path: '/passkeys/options', summary: 'Options for making a passkey', session: true, ok: [200, loose] },
			{ method: 'post', path: '/passkeys', summary: 'Add a passkey', session: true, body: { response: loose, name: string, password: string }, optional: ['name', 'password'], ok: [201, { type: 'object', properties: { id: string, name: string }, required: ['id', 'name'] }], fails: [403, 429] },
			{ method: 'get', path: '/passkeys', summary: 'The passkeys of the user', session: true, ok: [200, { type: 'array', items: loose }] },
			{ method: 'delete', path: '/passkeys/{id}', summary: 'Remove a passkey', session: true, body: { password: string }, optional: ['password'], ok: [204, null], fails: [403, 404, 429] },
			{ method: 'post', path: '/passkey/options', summary: 'Options for signing in with a passkey', ok: [200, loose], fails: [429] },
			{ method: 'post', path: '/passkey/login', summary: 'Sign in with a passkey', body: { response: loose }, ok: [200, signIn], fails: [401, 403, 429] },
			{ method: 'post', path: '/passkey/second/options', summary: 'Options for a passkey as the second step', body: { ticket: string }, ok: [200, loose], fails: [401, 429] },
			{ method: 'post', path: '/passkey/second', summary: 'The second step with a passkey', body: { ticket: string, response: loose }, ok: [200, ref('AuthStarted')], fails: [401, 429] },
		);
	}
	if (providers) {
		operations.push(
			{ method: 'post', path: '/oauth/{provider}/start', summary: 'Start signing in through a provider', body: { link: { type: 'boolean' } }, optional: ['link'], ok: [200, { type: 'object', properties: { url: string, binding: string }, required: ['url', 'binding'] }], fails: [401, 404, 502] },
			{ method: 'post', path: '/oauth/{provider}/callback', summary: 'Where Apple posts its answer', ok: [303, null], fails: [404] },
			{ method: 'post', path: '/oauth/{provider}/finish', summary: 'Finish signing in through a provider', body: { callbackUrl: string, binding: string }, ok: [200, { anyOf: [signIn, { type: 'object', properties: { linked: { type: 'boolean' } }, required: ['linked'] }] }], fails: [403, 404] },
			{ method: 'get', path: '/identities', summary: 'The providers linked to the user', session: true, ok: [200, { type: 'array', items: loose }] },
			{ method: 'delete', path: '/identities/{provider}', summary: 'Unlink a provider', session: true, body: { password: string }, optional: ['password'], ok: [204, null], fails: [403, 409, 429] },
		);
	}

	const failure = (description: string) => ({ description, content: { 'application/json': { schema: ref('AuthError') } } });
	const failures: Record<number, string> = {
		401: 'Not signed in, or wrong credentials',
		403: 'Refused',
		404: 'Not found, or not on',
		409: 'The state does not allow it',
		429: 'Too many attempts; `Retry-After` says for how many seconds',
		502: 'The provider could not be reached',
	};
	const paths: Record<string, Record<string, unknown>> = {};
	for (const op of operations) {
		const parameters = [...op.path.matchAll(/\{(\w+)\}/g)].map(([, name]) => ({ name, in: 'path', required: true, schema: string }));
		const responses: Record<string, unknown> = {
			[op.ok[0]]: op.ok[1] ? { description: 'OK', content: { 'application/json': { schema: op.ok[1] } } } : { description: op.ok[0] === 303 ? 'Sent on to the app' : 'Done' },
		};
		if (op.body) responses[400] = failure('The body is not what the route takes');
		for (const status of new Set([...(op.session ? [401] : []), ...(op.fails ?? [])])) responses[status] = failure(failures[status]);
		(paths[`${prefix}${op.path}`] ??= {})[op.method] = {
			tags: [tag],
			summary: op.summary,
			operationId: `auth_${op.method}_${op.path.replace(/[{}]/g, '').replace(/[^a-zA-Z0-9]+/g, '_').replace(/^_|_$/g, '')}`,
			...(parameters.length ? { parameters } : {}),
			...(op.body
				? { requestBody: { required: true, content: { 'application/json': { schema: { type: 'object', properties: op.body, required: Object.keys(op.body).filter((name) => !op.optional?.includes(name)) } } } } }
				: {}),
			responses,
			...(op.session ? { security: [{ authSession: [] }] } : {}),
		};
	}

	const user = ref('AuthUser');
	return {
		paths,
		components: {
			securitySchemes: { authSession: cookie ? { type: 'apiKey', in: 'cookie', name: cookie } : { type: 'http', scheme: 'bearer' } },
			schemas: {
				AuthError: { type: 'object', properties: { error: string, issues: loose, retryAfter: { type: 'integer' } }, required: ['error'] },
				AuthUser: { type: 'object', properties: { id: string, email }, required: ['id', 'email'], additionalProperties: true },
				// with cookie sessions the token is left out and a cookie is set
				AuthStarted: { type: 'object', properties: { token: string, user }, required: ['user'] },
				AuthSignIn: { anyOf: [ref('AuthStarted'), { type: 'object', properties: { twoFactor: { type: 'boolean' }, ticket: string }, required: ['twoFactor', 'ticket'] }] },
				AuthMe: {
					type: 'object',
					properties: { user, twoFactor: { type: 'object', properties: { enabled: { type: 'boolean' }, required: { type: 'boolean' } }, required: ['enabled', 'required'] }, impersonatedBy: string },
					required: ['user', 'twoFactor'],
					additionalProperties: true,
				},
				AuthOtpSetup: { type: 'object', properties: { secret: string, uri: string, qr: { type: ['string', 'null'] } }, required: ['secret', 'uri', 'qr'] },
				AuthBackupCodes: { type: 'object', properties: { backupCodes: { type: 'array', items: string } }, required: ['backupCodes'] },
				AuthSession: {
					type: 'object',
					properties: {
						id: string,
						createdAt: { type: ['string', 'null'], format: 'date-time' },
						lastUsedAt: { type: ['string', 'null'], format: 'date-time' },
						expiresAt: { type: 'string', format: 'date-time' },
						userAgent: { type: ['string', 'null'] },
						address: { type: ['string', 'null'] },
						impersonatedBy: { type: ['string', 'null'] },
						current: { type: 'boolean' },
					},
					required: ['id', 'expiresAt', 'current'],
				},
				AuthApiKey: {
					type: 'object',
					properties: {
						id: string,
						name: string,
						hint: string,
						data: loose,
						createdAt: { type: 'string', format: 'date-time' },
						lastUsedAt: { type: ['string', 'null'], format: 'date-time' },
						expiresAt: { type: ['string', 'null'], format: 'date-time' },
					},
					required: ['id', 'name', 'hint', 'createdAt'],
				},
			},
		},
	};
}
