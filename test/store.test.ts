import { DatabaseSync } from 'node:sqlite';
import { beforeEach, describe, expect, it } from 'vitest';
import { base32, createInvites, createTables, createTokens, createTwoFactor, totp, userRealm } from '../src/index.ts';

let db: DatabaseSync;
beforeEach(async () => {
	db = new DatabaseSync(':memory:');
	db.exec('PRAGMA foreign_keys = ON');
	await createTables(db);
	db.prepare("INSERT INTO users (id, email, password_hash, created_at) VALUES ('u1', 'ana@example.com', '', ?)").run(new Date().toISOString());
});

describe('tokens', () => {
	it('works once, and only for its kind', async () => {
		const tokens = createTokens(db);
		const token = await tokens.issue('reset', 'user', 'u1', 'ana@example.com');
		expect(await tokens.find(token, 'magic')).toBeUndefined();
		expect(await tokens.find(token, 'reset')).toMatchObject({ subject: 'user', subject_id: 'u1' });
		expect(await tokens.consume(token, 'magic')).toBeUndefined();
		expect(await tokens.consume(token, 'reset')).toMatchObject({ subject: 'user', subject_id: 'u1' });
		expect(await tokens.find(token, 'reset')).toBeUndefined();
		expect(await tokens.consume(token, 'reset')).toBeUndefined();
	});

	it('is stored as a hash', () => {
		const token = createTokens(db).issue('magic', 'user', 'u1', 'ana@example.com');
		const rows = db.prepare('SELECT token_hash FROM auth_tokens').all() as { token_hash: string }[];
		expect(rows.map((r) => r.token_hash)).not.toContain(token);
	});

	it('is replaced by a newer one of the same kind, and expires', async () => {
		const tokens = createTokens(db);
		const first = await tokens.issue('reset', 'user', 'u1', 'ana@example.com');
		const second = await tokens.issue('reset', 'user', 'u1', 'ana@example.com');
		expect(await tokens.consume(first, 'reset')).toBeUndefined();
		db.exec("UPDATE auth_tokens SET expires_at = '2000-01-01T00:00:00.000Z'");
		expect(await tokens.consume(second, 'reset')).toBeUndefined();
	});

	it('can be revoked', async () => {
		const tokens = createTokens(db);
		const token = await tokens.issue('magic', 'user', 'u1', 'ana@example.com');
		await tokens.revoke('user', 'u1');
		expect(await tokens.consume(token, 'magic')).toBeUndefined();
	});
});

describe('invites', () => {
	it('carries the data it was made with, and is found by its token until it is used', async () => {
		const invites = createInvites(db);
		const { invite, token } = await invites.issue('new@example.com', { role: 'editor' }, { createdBy: 'ana@example.com' });
		expect(await invites.find(token)).toMatchObject({ id: invite.id, email: 'new@example.com', data: { role: 'editor' }, createdBy: 'ana@example.com', userId: null });
		await invites.use(invite.id);
		expect(await invites.find(token)).toBeUndefined();
	});

	it('replaces an earlier invite for the same email', async () => {
		const invites = createInvites(db);
		const first = await invites.issue('new@example.com', { role: 'author' });
		await invites.issue('new@example.com', { role: 'editor' });
		expect(await invites.find(first.token)).toBeUndefined();
		expect((await invites.list()).map((i) => i.data)).toEqual([{ role: 'editor' }]);
	});

	it('drops the expired ones from the list, and says whether a revoke found one', async () => {
		const invites = createInvites(db);
		const { invite } = await invites.issue('new@example.com', {});
		expect(await invites.revoke(invite.id)).toBe(true);
		expect(await invites.revoke(invite.id)).toBe(false);
		await invites.issue('old@example.com', {});
		db.exec("UPDATE invites SET expires_at = '2000-01-01T00:00:00.000Z'");
		expect(await invites.list()).toEqual([]);
	});
});

describe('two-factor', () => {
	const codeNow = (secret: Buffer, offset = 0) => totp(secret, Math.floor(Date.now() / 30_000) + offset);

	it('turns on with a code from the app, and refuses the same step twice', async () => {
		const two = createTwoFactor(db, userRealm);
		const secret = await two.begin('u1');
		expect(await two.enabled('u1')).toBe(false);
		expect(await two.useCode('u1', codeNow(secret))).toBe('app');
		await two.turnOn('u1');
		expect(await two.enabled('u1')).toBe(true);
		expect(await two.useCode('u1', codeNow(secret))).toBeNull();
		expect(await two.useCode('u1', codeNow(secret, 1))).toBe('app');
	});

	it('refuses a wrong code', async () => {
		const two = createTwoFactor(db, userRealm);
		await two.begin('u1');
		expect(await two.useCode('u1', '000000')).toBeNull();
		expect(await two.useCode('u1', 'abc')).toBeNull();
		expect(await two.useCode('nobody', '123456')).toBeNull();
	});

	it('gives ten backup codes, each of which works once', async () => {
		const two = createTwoFactor(db, userRealm);
		await two.begin('u1');
		const codes = await two.newBackupCodes('u1');
		expect(codes).toHaveLength(10);
		expect(await two.useCode('u1', codes[3])).toBe('backup');
		expect(await two.useCode('u1', codes[3])).toBeNull();
		expect(await two.useCode('u1', codes[4])).toBe('backup');
	});

	it('stores only hashes of the backup codes, and forgets everything on reset', async () => {
		const two = createTwoFactor(db, userRealm);
		await two.begin('u1');
		const codes = await two.newBackupCodes('u1');
		const stored = (db.prepare('SELECT backup_codes FROM users').get() as { backup_codes: string }).backup_codes;
		expect(stored).not.toContain(codes[0].replace('-', ''));
		await two.reset('u1');
		expect(await two.state('u1')).toMatchObject({ totp_secret: null, backup_codes: null });
	});

	it('makes the address an authenticator app takes', () => {
		const setup = createTwoFactor(db, userRealm).otpSetup('ana@example.com', Buffer.from('12345678901234567890'), 'My App');
		expect(setup.secret).toBe(base32(Buffer.from('12345678901234567890')));
		expect(setup.uri).toBe(`otpauth://totp/My%20App:ana%40example.com?secret=${setup.secret}&issuer=My%20App`);
		expect(setup.qr).toContain('<svg');
	});
});
