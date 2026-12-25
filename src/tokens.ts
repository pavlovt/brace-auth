import { randomBytes } from 'node:crypto';
import { hashToken } from './crypto.ts';
import type { Db } from './db.ts';

export type TokenKind = 'reset' | 'magic' | 'verify' | 'exchange';
/** Whose token it is: the name of a realm's subject, such as `user` or `visitor`. */
export type TokenSubject = string;
export type TokenRow = { kind: TokenKind; subject: TokenSubject; subject_id: string; email: string; extra: string | null };

/** How long each kind of link works, in minutes. */
export const lifetimes: Record<TokenKind, number> = { magic: 15, reset: 30, verify: 24 * 60, exchange: 2 };

/**
 * Single-use links sent by email: a password reset, a magic link, a check of an address. Only the hash of a
 * token is stored, so a copy of the database can't be used, and a token is checked and used up by one
 * statement, so it can't be used twice at once.
 */
export function createTokens(db: Db) {
	const insert = db.prepare('INSERT INTO auth_tokens (token_hash, kind, subject, subject_id, email, extra, expires_at, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)');
	const peek = db.prepare('SELECT kind, subject, subject_id, email, extra FROM auth_tokens WHERE token_hash = ? AND kind = ? AND expires_at > ?');
	const use = db.prepare('DELETE FROM auth_tokens WHERE token_hash = ? AND kind = ? AND expires_at > ? RETURNING kind, subject, subject_id, email, extra');
	const forget = db.prepare('DELETE FROM auth_tokens WHERE subject = ? AND subject_id = ? AND (? IS NULL OR kind = ?)');
	const prune = db.prepare('DELETE FROM auth_tokens WHERE expires_at <= ?');

	return {
		/**
		 * A new token for the subject, replacing its older ones of the same kind. Returns the token itself, to be sent once.
		 * `value` is for a token the caller made itself, such as a short code tied to an email.
		 */
		issue(kind: TokenKind, subject: TokenSubject, subjectId: string, email: string, extra: string | null = null, value?: string): string {
			const now = Date.now();
			prune.run(new Date(now).toISOString());
			forget.run(subject, subjectId, kind, kind);
			const token = value ?? randomBytes(32).toString('base64url');
			insert.run(hashToken(token), kind, subject, subjectId, email, extra, new Date(now + lifetimes[kind] * 60_000).toISOString(), new Date(now).toISOString());
			return token;
		},
		/** Looks up an unexpired token without consuming it; undefined when unknown, of another kind or expired. */
		find(token: unknown, kind: TokenKind): TokenRow | undefined {
			if (typeof token !== 'string' || !token) return undefined;
			return peek.get(hashToken(token), kind, new Date().toISOString()) as TokenRow | undefined;
		},
		/** Uses a token up, and says whose it was; undefined when it is unknown, of another kind, used or expired. */
		consume(token: unknown, kind: TokenKind): TokenRow | undefined {
			if (typeof token !== 'string' || !token) return undefined;
			return use.get(hashToken(token), kind, new Date().toISOString()) as TokenRow | undefined;
		},
		/** Drops the subject's tokens, of one kind or of all. */
		revoke(subject: TokenSubject, subjectId: string, kind: TokenKind | null = null) {
			forget.run(subject, subjectId, kind, kind);
		},
	};
}
