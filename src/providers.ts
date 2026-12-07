// What talks to the sign-in providers. The protocol itself (PKCE, state and nonce checks, ID token signatures) is done by
// `oauth4webapi`, an optional peer dependency loaded when a provider is used.
import { createPrivateKey, sign } from 'node:crypto';

/**
 * A provider people can sign in through. The key in the app's providers is its name in URLs, such as `google`.
 * Keep in step with `AuthProvider` of @brace-cms/schema.
 */
export type Provider =
	| { type: 'google' | 'github'; clientId: string; clientSecret: string }
	| {
			type: 'microsoft';
			clientId: string;
			clientSecret: string;
			/** The tenant id or domain. `common`, `organizations` and `consumers` don't work: they have no one issuer. */
			tenant: string;
			/** Takes the email Microsoft gives as proven, which it isn't for most accounts. Only for a tenant you control. */
			trustEmail?: boolean;
	  }
	| { type: 'apple'; clientId: string; teamId: string; keyId: string; privateKey: string }
	| { type: 'oidc'; issuer: string; clientId: string; clientSecret: string; label?: string };

/** Who the provider says the person is. */
export type Identity = { subject: string; email: string | null; emailVerified: boolean };

type Flow = { redirectUri: string; state: string; nonce: string; verifier: string };

/** What talks to the provider. `oauth4webapi` does it in production; tests pass a fake. */
export type OAuthClient = {
	authorizationUrl(provider: Provider, flow: Flow & { challenge: string }): Promise<string>;
	/** Checks the provider's answer and trades the code for who signed in. Throws when anything is wrong. */
	complete(provider: Provider, flow: Flow & { callbackUrl: URL }): Promise<Identity>;
};

const label: Record<Provider['type'], string> = { google: 'Google', microsoft: 'Microsoft', github: 'GitHub', apple: 'Apple', oidc: 'Single sign-on' };

/** The issuer to discover the endpoints of, or null for GitHub, which has no discovery. */
export function issuerOf(provider: Provider): string | null {
	switch (provider.type) {
		case 'google':
			return 'https://accounts.google.com';
		case 'microsoft':
			return `https://login.microsoftonline.com/${provider.tenant}/v2.0`;
		case 'apple':
			return 'https://appleid.apple.com';
		case 'oidc':
			return provider.issuer;
		default:
			return null;
	}
}

const scopes: Record<Provider['type'], string> = {
	google: 'openid email profile',
	microsoft: 'openid email profile',
	apple: 'name email',
	oidc: 'openid email profile',
	github: 'read:user user:email',
};

/** What a provider is called on the login page. */
export const labelOf = (name: string, provider: Provider) => ('label' in provider && provider.label) || label[provider.type] || name;

const b64 = (value: string | Buffer) => Buffer.from(value).toString('base64url');

/** Apple's client secret is a short-lived JWT signed with the team's key (ES256), made here with node:crypto. */
export function appleClientSecret(provider: Extract<Provider, { type: 'apple' }>, now = Date.now()): string {
	const iat = Math.floor(now / 1000);
	const head = b64(JSON.stringify({ alg: 'ES256', kid: provider.keyId }));
	const body = b64(JSON.stringify({ iss: provider.teamId, iat, exp: iat + 600, aud: 'https://appleid.apple.com', sub: provider.clientId }));
	const signature = sign('sha256', Buffer.from(`${head}.${body}`), { key: createPrivateKey(provider.privateKey), dsaEncoding: 'ieee-p1363' });
	return `${head}.${body}.${b64(signature)}`;
}

/** A name in a variable, so bundlers and TypeScript don't go looking for the package. */
const load = async () => {
	const name = 'oauth4webapi';
	try {
		return (await import(name)) as any;
	} catch {
		throw new Error('Sign in through a provider needs oauth4webapi: run `npm install oauth4webapi`');
	}
};

/** The client that uses `oauth4webapi`. Written against its documented API; not run against real providers. */
export function libraryClient(): OAuthClient {
	const github = {
		issuer: 'https://github.com',
		authorization_endpoint: 'https://github.com/login/oauth/authorize',
		token_endpoint: 'https://github.com/login/oauth/access_token',
	};
	const server = async (oauth: any, provider: Provider) => {
		const issuer = issuerOf(provider);
		if (!issuer) return github;
		const response = await oauth.discoveryRequest(new URL(issuer), { algorithm: 'oidc' });
		return oauth.processDiscoveryResponse(new URL(issuer), response);
	};
	const secretOf = (provider: Provider) => (provider.type === 'apple' ? appleClientSecret(provider) : (provider as { clientSecret: string }).clientSecret);
	return {
		async authorizationUrl(provider, flow) {
			const oauth = await load();
			const as = await server(oauth, provider);
			const url = new URL(as.authorization_endpoint);
			url.searchParams.set('client_id', provider.clientId);
			url.searchParams.set('redirect_uri', flow.redirectUri);
			url.searchParams.set('response_type', 'code');
			url.searchParams.set('scope', scopes[provider.type]);
			url.searchParams.set('state', flow.state);
			url.searchParams.set('code_challenge', flow.challenge);
			url.searchParams.set('code_challenge_method', 'S256');
			if (provider.type !== 'github') url.searchParams.set('nonce', flow.nonce);
			// Apple wants the answer posted when it is asked for the name or the email
			if (provider.type === 'apple') url.searchParams.set('response_mode', 'form_post');
			return url.href;
		},
		async complete(provider, flow) {
			const oauth = await load();
			const as = await server(oauth, provider);
			const client = { client_id: provider.clientId };
			const auth = oauth.ClientSecretPost(secretOf(provider));
			const params = oauth.validateAuthResponse(as, client, flow.callbackUrl, flow.state);
			const response = await oauth.authorizationCodeGrantRequest(as, client, auth, params, flow.redirectUri, flow.verifier);
			if (provider.type === 'github') {
				const result = await oauth.processAuthorizationCodeOAuth2Response(as, client, response);
				const headers = { authorization: `Bearer ${result.access_token}`, accept: 'application/json', 'user-agent': 'brace-auth' };
				const profile = (await (await fetch('https://api.github.com/user', { headers })).json()) as { id?: number };
				const emails = (await (await fetch('https://api.github.com/user/emails', { headers })).json()) as { email: string; primary: boolean; verified: boolean }[];
				const primary = Array.isArray(emails) ? emails.find((e) => e.primary && e.verified) : undefined;
				if (profile.id === undefined) throw new Error('GitHub gave no user');
				return { subject: String(profile.id), email: primary?.email ?? null, emailVerified: !!primary };
			}
			const result = await oauth.processAuthorizationCodeResponse(as, client, response, { expectedNonce: flow.nonce, requireIdToken: true });
			const claims = oauth.getValidatedIdTokenClaims(result);
			if (!claims) throw new Error('The provider gave no ID token');
			const email = typeof claims.email === 'string' ? claims.email.toLowerCase() : null;
			return { subject: String(claims.sub), email, emailVerified: !!email && (claims.email_verified === true || claims.email_verified === 'true') };
		},
	};
}
