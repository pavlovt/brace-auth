import { randomBytes, randomInt, timingSafeEqual } from 'node:crypto';
import { base32, hashToken, totp } from './crypto.ts';
import type { Db, Realm } from './db.ts';
import { qrSvg } from './qr.ts';

const backupCodeCount = 10;

export type TwoFactorState = { totp_secret: string | null; totp_enabled_at: string | null; totp_step: number | null; backup_codes: string | null };

/**
 * Two-factor login with a code from an authenticator app (TOTP) or one of ten backup codes, on the accounts
 * table of the realm.
 */
export function createTwoFactor(db: Db, realm: Realm) {
	const table = realm.accounts;
	const stateOf = db.prepare(`SELECT totp_secret, totp_enabled_at, totp_step, backup_codes FROM ${table} WHERE id = ?`);
	const start = db.prepare(`UPDATE ${table} SET totp_secret = ?, totp_step = NULL WHERE id = ?`);
	const turnOn = db.prepare(`UPDATE ${table} SET totp_enabled_at = ? WHERE id = ?`);
	const setStep = db.prepare(`UPDATE ${table} SET totp_step = ? WHERE id = ?`);
	const setBackupCodes = db.prepare(`UPDATE ${table} SET backup_codes = ? WHERE id = ?`);
	const clear = db.prepare(`UPDATE ${table} SET totp_secret = NULL, totp_enabled_at = NULL, totp_step = NULL, backup_codes = NULL WHERE id = ?`);

	const state = (id: string) => stateOf.get(id) as TwoFactorState | undefined;
	const enabled = (id: string) => !!state(id)?.totp_enabled_at;

	/** New backup codes, replacing the old ones. Only their hashes are kept, so they are shown once. */
	const newBackupCodes = (id: string) => {
		const codes = Array.from({ length: backupCodeCount }, () => String(randomInt(0, 1e10)).padStart(10, '0'));
		setBackupCodes.run(JSON.stringify(codes.map(hashToken)), id);
		return codes.map((code) => `${code.slice(0, 5)}-${code.slice(5)}`);
	};

	/** Checks a code from the app or a backup code, and uses it up, so neither works twice. */
	const useCode = (id: string, input: unknown): 'app' | 'backup' | null => {
		const row = state(id);
		const code = typeof input === 'string' ? input.replace(/[\s-]/g, '') : '';
		if (!row?.totp_secret) return null;
		if (/^\d{6}$/.test(code)) {
			const secret = Buffer.from(row.totp_secret, 'base64');
			const now = Math.floor(Date.now() / 30_000);
			// a step either side allows for a phone whose clock is a little off
			for (const step of [now - 1, now, now + 1]) {
				if (step > (row.totp_step ?? -1) && timingSafeEqual(Buffer.from(totp(secret, step)), Buffer.from(code))) {
					setStep.run(step, id);
					return 'app';
				}
			}
		} else if (/^\d{10}$/.test(code) && row.backup_codes) {
			const hashes = JSON.parse(row.backup_codes) as string[];
			const at = hashes.indexOf(hashToken(code));
			if (at >= 0) {
				setBackupCodes.run(JSON.stringify(hashes.toSpliced(at, 1)), id);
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
		/** Starts setting up: a new secret, not yet in force. */
		begin(id: string) {
			const secret = randomBytes(20);
			start.run(secret.toString('base64'), id);
			return secret;
		},
		turnOn: (id: string) => void turnOn.run(new Date().toISOString(), id),
		/** Turns two-factor login off and forgets the secret and the backup codes. */
		reset: (id: string) => void clear.run(id),
	};
}
