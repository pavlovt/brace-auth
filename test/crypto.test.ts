import * as crypto from 'node:crypto';
import { describe, expect, it, vi } from 'vitest';

vi.mock('node:crypto', async (importOriginal) => {
	const actual = await importOriginal<typeof import('node:crypto')>();
	return {
		...actual,
		scrypt: vi.fn(actual.scrypt),
	};
});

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

	it('returns false for malformed scrypt hashes without throwing or calling scrypt', async () => {
		vi.mocked(crypto.scrypt).mockClear();
		expect(await verifyPassword('x', 'scrypt$!$!')).toBe(false);
		expect(await verifyPassword('x', 'scrypt$a$b$c')).toBe(false);
		expect(crypto.scrypt).not.toHaveBeenCalled();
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
	it('says how long to wait once a key has used up its goes, and forgets after clear', async () => {
		const limiter = createLimiter({ max: 2, windowMs: 60_000 });
		expect(await limiter.hit('a')).toBe(0);
		expect(await limiter.hit('a')).toBe(0);
		expect(await limiter.hit('a')).toBeGreaterThan(0);
		expect(await limiter.hit('b')).toBe(0);
		await limiter.clear('a');
		expect(await limiter.hit('a')).toBe(0);
	});

	it('evicts the least recently hit entries past its capacity while keeping active keys', async () => {
		const limiter = createLimiter({ max: 2, windowMs: 60_000 });
		await limiter.hit('keep');
		for (let i = 0; i < 10_005; i++) {
			// touch 'keep' periodically so it stays recently used
			if (i % 5000 === 0) await limiter.hit('keep');
			await limiter.hit(`k${i}`);
		}
		expect(await limiter.blocked('keep')).toBeGreaterThan(0);
		expect(await limiter.blocked('k0')).toBe(0);
	});
});
