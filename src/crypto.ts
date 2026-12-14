import { createHash, createHmac, randomBytes, scrypt, timingSafeEqual } from 'node:crypto';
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

export const emailSchema = v.pipe(v.string('Required'), v.trim(), v.toLowerCase(), v.email('Must be an email address'));
export const passwordSchema = v.pipe(v.string('Required'), v.minLength(8, 'At least 8 characters'), v.maxLength(200));
export function bearer(header: string | undefined): string | undefined {
	const match = header?.match(/^Bearer\s+(\S+)$/i);
	return match?.[1];
}
