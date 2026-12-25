import { randomBytes } from 'node:crypto';
import { hashToken } from './crypto.ts';
import { open, type Database } from './db.ts';

export type TokenKind = 'reset' | 'magic' | 'verify' | 'exchange';
/** Whose token it is: the name of a realm's subject, such as `user` or `visitor`. */
export type TokenSubject = string;
export type TokenRow = { kind: TokenKind; subject: TokenSubject; subject_id: string; email: string; extra: string | null };

/** How long each kind of link works, in minutes. */
export const lifetimes: Record<TokenKind, number> = { magic: 15, reset: 30, verify: 24 * 60, exchange: 2 };

/**
 * Single-use links sent by email: a password reset, a magic link, a check of an address. Only the hash of a
 * token is stored, so a copy of the database can't be used, and a token is used up by one statement that says
 * whether it was the one to do so, so it can't be used twice at once.
 */
export function createTokens(database: Database) {
	const db = open(database);
	const insert = db.prepare('INSERT INTO auth_tokens (token_hash, kind, subject, subject_id, email, extra, expires_at, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)');
	const peek = db.prepare('SELECT kind, subject, subject_id, email, extra FROM auth_tokens WHERE token_hash = ? AND kind = ? AND expires_at > ?');
	const use = db.prepare('DELETE FROM auth_tokens WHERE token_hash = ? AND kind = ? AND expires_at > ?');
	const forget = db.prepare('DELETE FROM auth_tokens WHERE subject = ? AND subject_id = ?');
	const forgetKind = db.prepare('DELETE FROM auth_tokens WHERE subject = ? AND subject_id = ? AND kind = ?');
	const prune = db.prepare('DELETE FROM auth_tokens WHERE expires_at <= ?');

	const revoke = async (subject: TokenSubject, subjectId: string, kind: TokenKind | null = null) => {
		if (kind) await forgetKind.run(subject, subjectId, kind);
		else await forget.run(subject, subjectId);
	};

	return {
		/**
		 * A new token for the subject, replacing its older ones of the same kind. Returns the token itself, to be sent once.
		 * `value` is for a token the caller made itself, such as a short code tied to an email.
		 */
		async issue(kind: TokenKind, subject: TokenSubject, subjectId: string, email: string, extra: string | null = null, value?: string): Promise<string> {
			const now = Date.now();
			await prune.run(new Date(now).toISOString());
			await revoke(subject, subjectId, kind);
			const token = value ?? randomBytes(32).toString('base64url');
			await insert.run(hashToken(token), kind, subject, subjectId, email, extra, new Date(now + lifetimes[kind] * 60_000).toISOString(), new Date(now).toISOString());
			return token;
		},
		/** Looks up an unexpired token without consuming it; undefined when unknown, of another kind or expired. */
		async find(token: unknown, kind: TokenKind): Promise<TokenRow | undefined> {
			if (typeof token !== 'string' || !token) return undefined;
			return (await peek.get(hashToken(token), kind, new Date().toISOString())) as TokenRow | undefined;
		},
		/** Uses a token up, and says whose it was; undefined when it is unknown, of another kind, used or expired. */
		async consume(token: unknown, kind: TokenKind): Promise<TokenRow | undefined> {
			if (typeof token !== 'string' || !token) return undefined;
			const hash = hashToken(token);
			const now = new Date().toISOString();
			const row = (await peek.get(hash, kind, now)) as TokenRow | undefined;
			// of two that read it at once, only the one whose delete took the row has it
			return row && (await use.run(hash, kind, now)).changes > 0 ? row : undefined;
		},
		/** Drops the subject's tokens, of one kind or of all. */
		revoke,
	};
}
