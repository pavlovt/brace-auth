import { describe, expect, it } from 'vitest';
import { base32, bearer, createLimiter, emailSchema, hashPassword, hashToken, totp, verifyPassword } from '../src/index.ts';
import * as v from 'valibot';

describe('passwords', () => {
	it('verifies the password that was hashed, and no other', async () => {
		const stored = await hashPassword('correct horse');
		expect(stored).toMatch(/^scrypt\$/);
		expect(await verifyPassword('correct horse', stored)).toBe(true);
		expect(await verifyPassword('wrong horse', stored)).toBe(false);
	});

	it('salts every hash', async () => {
		expect(await hashPassword('same')).not.toBe(await hashPassword('same'));
	});

	it('refuses a stored value of another scheme', async () => {
		expect(await verifyPassword('x', 'md5$a$b')).toBe(false);
		expect(await verifyPassword('x', '')).toBe(false);
	});
});

describe('tokens', () => {
	it('hashes to 64 hex characters, the same every time', () => {
		expect(hashToken('abc')).toBe('ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad');
	});

	it('reads a bearer header', () => {
		expect(bearer('Bearer abc')).toBe('abc');
		expect(bearer('bearer abc')).toBe('abc');
		expect(bearer('Basic abc')).toBeUndefined();
		expect(bearer(undefined)).toBeUndefined();
	});
});

describe('two-factor codes', () => {
	// RFC 6238, appendix B: the SHA-1 secret, at 59 seconds (the first 30-second step), is 94287082; six digits end the same
	it('matches the RFC 6238 test vector', () => {
		expect(totp(Buffer.from('12345678901234567890'), 1)).toBe('287082');
	});

	// RFC 4648, section 10
	it('encodes base32 as RFC 4648 does, without padding', () => {
		expect(base32(Buffer.from(''))).toBe('');
		expect(base32(Buffer.from('f'))).toBe('MY');
		expect(base32(Buffer.from('fo'))).toBe('MZXQ');
		expect(base32(Buffer.from('foobar'))).toBe('MZXW6YTBOI');
	});
});

describe('email', () => {
	it('is trimmed and lowercased', () => {
		expect(v.parse(emailSchema, '  Ana@Example.COM ')).toBe('ana@example.com');
		expect(v.safeParse(emailSchema, 'not an email').success).toBe(false);
	});
});

describe('limiter', () => {
	it('says how long to wait once a key has used up its goes, and forgets after clear', () => {
		const limiter = createLimiter({ max: 2, windowMs: 60_000 });
		expect(limiter.hit('a')).toBe(0);
		expect(limiter.hit('a')).toBe(0);
		expect(limiter.hit('a')).toBeGreaterThan(0);
		expect(limiter.hit('b')).toBe(0);
		limiter.clear('a');
		expect(limiter.hit('a')).toBe(0);
	});
});
