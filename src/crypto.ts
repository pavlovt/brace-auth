import { createCipheriv, createDecipheriv, createHash, createHmac, hkdfSync, randomBytes, scrypt, timingSafeEqual } from 'node:crypto';
import { promisify } from 'node:util';
import * as v from 'valibot';

const scryptAsync = promisify(scrypt) as (password: string, salt: Buffer, keylen: number) => Promise<Buffer>;

/** Stored as `scrypt$<salt>$<hash>`, both base64. */
export async function hashPassword(password: string): Promise<string> {
	const salt = randomBytes(16);
	const hash = await scryptAsync(password, salt, 64);
	return `scrypt$${salt.toString('base64')}$${hash.toString('base64')}`;
}

export async function verifyPassword(password: string, stored: string): Promise<boolean> {
	const parts = stored.split('$');
	if (parts.length !== 3 || parts[0] !== 'scrypt' || !parts[1] || !parts[2]) return false;
	const salt = Buffer.from(parts[1], 'base64');
	const expected = Buffer.from(parts[2], 'base64');
	if (!salt.length || !expected.length) return false;
	const actual = await scryptAsync(password, salt, expected.length);
	return timingSafeEqual(actual, expected);
}

/** Tokens are stored only as a hash, so a copy of the database can't be used to log in. */
export const hashToken = (token: string) => createHash('sha256').update(token).digest('hex');

/** HOTP (RFC 4226) for a counter; TOTP (RFC 6238) passes the number of the 30-second step. Six digits. */
export function totp(secret: Buffer, step: number): string {
	const counter = Buffer.alloc(8);
	counter.writeBigUInt64BE(BigInt(step));
	const mac = createHmac('sha1', secret).update(counter).digest();
	const at = mac[mac.length - 1] & 0xf;
	return String((mac.readUInt32BE(at) & 0x7fffffff) % 1_000_000).padStart(6, '0');
}

/** RFC 4648 base32 without padding, which is how authenticator apps take secrets. */
export function base32(bytes: Buffer): string {
	const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
	let out = '';
	let bits = 0;
	let value = 0;
	for (const byte of bytes) {
		value = ((value << 8) | byte) & 0xfff;
		bits += 8;
		while (bits >= 5) {
			out += alphabet[(value >>> (bits - 5)) & 31];
			bits -= 5;
		}
	}
	return bits > 0 ? out + alphabet[(value << (5 - bits)) & 31] : out;
}

export const maxFailures = 5;
export const lockMinutes = 15;

// no address is longer than 254 characters, and the column that holds one is not either
export const emailSchema = v.pipe(v.string('Required'), v.trim(), v.toLowerCase(), v.email('Must be an email address'), v.maxLength(254, 'Too long'));
export const passwordSchema = v.pipe(v.string('Required'), v.minLength(8, 'At least 8 characters'), v.maxLength(200));
export function bearer(header: string | undefined): string | undefined {
	const match = header?.match(/^Bearer\s+(\S+)$/i);
	return match?.[1];
}

/**
 * Encrypts small secrets with a key made from the app's own secret (AES-256-GCM). What `seal` gives starts with
 * `enc:`; `open` gives null for anything it cannot read, such as a value sealed with another key.
 */
export function secretBox(secret: string, purpose = 'brace-auth') {
	if (secret.length < 32) throw new Error('brace-auth: the encryption key must be at least 32 characters');
	const key = Buffer.from(hkdfSync('sha256', secret, '', purpose, 32));
	return {
		seal(plain: Buffer): string {
			const iv = randomBytes(12);
			const cipher = createCipheriv('aes-256-gcm', key, iv);
			const body = Buffer.concat([cipher.update(plain), cipher.final()]);
			return `enc:${Buffer.concat([iv, cipher.getAuthTag(), body]).toString('base64')}`;
		},
		open(sealed: string): Buffer | null {
			if (!sealed.startsWith('enc:')) return null;
			const raw = Buffer.from(sealed.slice(4), 'base64');
			if (raw.length < 28) return null;
			try {
				const decipher = createDecipheriv('aes-256-gcm', key, raw.subarray(0, 12));
				decipher.setAuthTag(raw.subarray(12, 28));
				return Buffer.concat([decipher.update(raw.subarray(28)), decipher.final()]);
			} catch {
				return null;
			}
		},
	};
}

/** Says what is wrong with a password, or null when it may be used. Given to `createAuth` as `checkPassword`. */
export type PasswordCheck = (password: string, about: { email: string }) => string | null | Promise<string | null>;

/**
 * A `checkPassword` that refuses passwords found in known breaches, asked of Have I Been Pwned. Only the first five
 * characters of the password's SHA-1 leave the server, so the service never learns the password. When the service
 * cannot be reached in time the password is allowed: a sign-up must not depend on someone else's server.
 */
export function breachedPassword({
	fetch: request = fetch,
	timeoutMs = 2000,
	message = 'This password has appeared in a data breach. Choose another.',
}: { fetch?: typeof fetch; timeoutMs?: number; message?: string } = {}): PasswordCheck {
	return async (password) => {
		const hash = createHash('sha1').update(password).digest('hex').toUpperCase();
		try {
			const answer = await request(`https://api.pwnedpasswords.com/range/${hash.slice(0, 5)}`, { headers: { 'Add-Padding': 'true' }, signal: AbortSignal.timeout(timeoutMs) });
			if (!answer.ok) return null;
			const rest = hash.slice(5);
			// padded answers carry made-up lines with a count of 0
			return (await answer.text()).split('\n').some((line) => line.startsWith(rest) && Number(line.split(':')[1]) > 0) ? message : null;
		} catch {
			return null;
		}
	};
}
