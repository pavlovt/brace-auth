import { randomBytes, randomInt, timingSafeEqual } from 'node:crypto';
import { base32, hashToken, secretBox, totp } from './crypto.ts';
import { open, type Database, type Realm } from './db.ts';
import { qrSvg } from './qr.ts';

const backupCodeCount = 10;
const sealedPrefix = 'enc:';

export type TwoFactorState = { totp_secret: string | null; totp_enabled_at: string | null; totp_step: number | null; backup_codes: string | null };

/**
 * Two-factor login with a code from an authenticator app (TOTP) or one of ten backup codes, on the accounts
 * table of the realm. With a `key`, the authenticator secrets are stored encrypted, so a copy of the database alone
 * cannot make codes; the secrets that were stored before are encrypted when this is made.
 */
export function createTwoFactor(database: Database, realm: Realm, { key }: { key?: string } = {}) {
	const db = open(database);
	const table = realm.accounts;
	const stateOf = db.prepare(`SELECT totp_secret, totp_enabled_at, totp_step, backup_codes FROM ${table} WHERE id = ?`);
	const start = db.prepare(`UPDATE ${table} SET totp_secret = ?, totp_step = NULL WHERE id = ?`);
	const turnOn = db.prepare(`UPDATE ${table} SET totp_enabled_at = ? WHERE id = ?`);
	const setStep = db.prepare(`UPDATE ${table} SET totp_step = ? WHERE id = ? AND (totp_step IS NULL OR totp_step < ?)`);
	const useBackupCode = db.prepare(`UPDATE ${table} SET backup_codes = ? WHERE id = ? AND backup_codes = ?`);
	const setBackupCodes = db.prepare(`UPDATE ${table} SET backup_codes = ? WHERE id = ?`);
	const clear = db.prepare(`UPDATE ${table} SET totp_secret = NULL, totp_enabled_at = NULL, totp_step = NULL, backup_codes = NULL WHERE id = ?`);

	const box = key ? secretBox(key, `brace-auth/totp/${table}`) : null;
	const stored = (secret: Buffer) => (box ? box.seal(secret) : secret.toString('base64'));
	/** The secret out of what is stored; null when it is encrypted and there is no key, or the key is another one. */
	const readSecret = (value: string | null): Buffer | null => {
		if (!value) return null;
		if (!value.startsWith(sealedPrefix)) return Buffer.from(value, 'base64');
		return box ? box.open(value) : null;
	};

	/**
	 * Run once at the start. A secret that cannot be read would refuse every code and lock its owner out, so that is
	 * said here; and with a key, the secrets that were stored plain are encrypted.
	 */
	const ready = async () => {
		const sealed = (await db.prepare(`SELECT totp_secret FROM ${table} WHERE totp_secret LIKE '${sealedPrefix}%'`).all()) as { totp_secret: string }[];
		if (sealed.some((row) => !box?.open(row.totp_secret))) {
			throw new Error(`brace-auth: ${table} has authenticator secrets that were encrypted with ${box ? 'another key' : 'a key, and none was given'}. Give the key they were stored with.`);
		}
		if (!box) return;
		const plain = (await db.prepare(`SELECT id, totp_secret FROM ${table} WHERE totp_secret IS NOT NULL AND totp_secret NOT LIKE '${sealedPrefix}%'`).all()) as { id: string; totp_secret: string }[];
		const keep = db.prepare(`UPDATE ${table} SET totp_secret = ? WHERE id = ? AND totp_secret = ?`);
		for (const row of plain) await keep.run(box.seal(Buffer.from(row.totp_secret, 'base64')), row.id, row.totp_secret);
	};

	const state = async (id: string) => (await stateOf.get(id)) as TwoFactorState | undefined;
	const enabled = async (id: string) => !!(await state(id))?.totp_enabled_at;

	/** New backup codes, replacing the old ones. Only their hashes are kept, so they are shown once. */
	const newBackupCodes = async (id: string) => {
		const codes = Array.from({ length: backupCodeCount }, () => String(randomInt(0, 1e10)).padStart(10, '0'));
		await setBackupCodes.run(JSON.stringify(codes.map(hashToken)), id);
		return codes.map((code) => `${code.slice(0, 5)}-${code.slice(5)}`);
	};

	/** Checks a code from the app or a backup code, and uses it up, so neither works twice. */
	const useCode = async (id: string, input: unknown): Promise<'app' | 'backup' | null> => {
		const row = await state(id);
		const code = typeof input === 'string' ? input.replace(/[\s-]/g, '') : '';
		if (!row?.totp_secret) return null;
		if (/^\d{6}$/.test(code)) {
			const secret = readSecret(row.totp_secret);
			if (!secret) return null;
			const now = Math.floor(Date.now() / 30_000);
			// a step either side allows for a phone whose clock is a little off
			for (const step of [now - 1, now, now + 1]) {
				if (step > (row.totp_step ?? -1) && timingSafeEqual(Buffer.from(totp(secret, step)), Buffer.from(code))) {
					// only the one that moved the step on has used the code, so it does not work twice at once
					if (!(await setStep.run(step, id, step)).changes) return null;
					return 'app';
				}
			}
		} else if (/^\d{10}$/.test(code) && row.backup_codes) {
			const hashes = JSON.parse(row.backup_codes) as string[];
			const at = hashes.indexOf(hashToken(code));
			if (at >= 0) {
				// only the one that took it out of the list as it was has used it
				if (!(await useBackupCode.run(JSON.stringify(hashes.toSpliced(at, 1)), id, row.backup_codes)).changes) return null;
				return 'backup';
			}
		}
		return null;
	};

	/** What an authenticator app needs to add the account: the secret, its otpauth address and a QR code. */
	const otpSetup = (email: string, secret: Buffer, issuer: string) => {
		const key = base32(secret);
		const uri = `otpauth://totp/${encodeURIComponent(issuer)}:${encodeURIComponent(email)}?secret=${key}&issuer=${encodeURIComponent(issuer)}`;
		return { secret: key, uri, qr: qrSvg(uri) };
	};

	return {
		state,
		enabled,
		newBackupCodes,
		useCode,
		otpSetup,
		/** The authenticator secret of an account, decrypted; null when there is none or it cannot be read. */
		secret: async (id: string) => readSecret((await state(id))?.totp_secret ?? null),
		ready,
		/** Starts setting up: a new secret, not yet in force. */
		async begin(id: string) {
			const secret = randomBytes(20);
			await start.run(stored(secret), id);
			return secret;
		},
		turnOn: async (id: string) => void (await turnOn.run(new Date().toISOString(), id)),
		/** Turns two-factor login off and forgets the secret and the backup codes. */
		reset: async (id: string) => void (await clear.run(id)),
	};
}
