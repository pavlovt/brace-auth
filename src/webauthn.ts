// What talks WebAuthn. The binary formats and signatures are checked by `@simplewebauthn/server`, an optional peer
// dependency loaded when passkeys are used.

export type StoredPasskey = { id: string; publicKey: Buffer; counter: number; transports: string[] };

/** What talks WebAuthn. `@simplewebauthn/server` does in production; tests pass a fake. */
export type WebAuthn = {
	/** Options for the browser to make a new passkey, as JSON. */
	registrationOptions(a: { rpId: string; rpName: string; userId: string; userName: string; exclude: string[] }): Promise<Record<string, any>>;
	/** The new passkey, or null when the browser's answer doesn't check out. */
	verifyRegistration(a: { response: any; challenge: string; origins: string[]; rpId: string }): Promise<Omit<StoredPasskey, 'transports'> & { transports: string[] } | null>;
	/** Options to sign in. No credentials listed: the browser offers the passkeys it has for the site. */
	authenticationOptions(a: { rpId: string; allow?: string[] }): Promise<Record<string, any>>;
	/** The new counter, or null when the answer doesn't check out. */
	verifyAuthentication(a: { response: any; challenge: string; origins: string[]; rpId: string; passkey: StoredPasskey }): Promise<{ counter: number } | null>;
};

const load = async () => {
	const name = '@simplewebauthn/server';
	try {
		return (await import(name)) as any;
	} catch {
		throw new Error('Passkeys need @simplewebauthn/server: run `npm install @simplewebauthn/server`');
	}
};

/** The client that uses `@simplewebauthn/server`. Written against its documented API; not run with real authenticators. */
export function libraryWebAuthn(): WebAuthn {
	return {
		async registrationOptions({ rpId, rpName, userId, userName, exclude }) {
			const lib = await load();
			return lib.generateRegistrationOptions({
				rpName,
				rpID: rpId,
				userName,
				userID: new TextEncoder().encode(userId),
				excludeCredentials: exclude.map((id) => ({ id })),
				// a passkey that can be found without typing the email, and asks for the person's PIN or finger
				authenticatorSelection: { residentKey: 'required', userVerification: 'required' },
			});
		},
		async verifyRegistration({ response, challenge, origins, rpId }) {
			const lib = await load();
			const result = await lib.verifyRegistrationResponse({ response, expectedChallenge: challenge, expectedOrigin: origins, expectedRPID: rpId, requireUserVerification: true });
			if (!result.verified || !result.registrationInfo) return null;
			const { credential } = result.registrationInfo;
			return { id: credential.id, publicKey: Buffer.from(credential.publicKey), counter: credential.counter, transports: credential.transports ?? response.response?.transports ?? [] };
		},
		async authenticationOptions({ rpId, allow }) {
			const lib = await load();
			return lib.generateAuthenticationOptions({ rpID: rpId, userVerification: 'required', allowCredentials: allow?.map((id) => ({ id })) });
		},
		async verifyAuthentication({ response, challenge, origins, rpId, passkey }) {
			const lib = await load();
			const result = await lib.verifyAuthenticationResponse({
				response,
				expectedChallenge: challenge,
				expectedOrigin: origins,
				expectedRPID: rpId,
				requireUserVerification: true,
				credential: { id: passkey.id, publicKey: new Uint8Array(passkey.publicKey), counter: passkey.counter, transports: passkey.transports },
			});
			return result.verified ? { counter: result.authenticationInfo.newCounter } : null;
		},
	};
}
