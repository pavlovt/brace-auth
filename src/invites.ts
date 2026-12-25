import { randomBytes, randomUUID } from 'node:crypto';
import { hashToken } from './crypto.ts';
import { open, type Database } from './db.ts';

/** What the app asked the invite to carry in `data`, such as a role, is opaque to the library. */
export type Invite = {
	id: string;
	email: string;
	/** The account a link is for when it resets that account's password; null when it makes a new one. */
	userId: string | null;
	createdBy: string | null;
	expiresAt: string;
	createdAt: string;
	data: Record<string, unknown>;
};

type Row = { id: string; email: string; user_id: string | null; created_by: string | null; expires_at: string; created_at: string; data: string | null };

const toInvite = (row: Row): Invite => ({
	id: row.id,
	email: row.email,
	userId: row.user_id,
	createdBy: row.created_by,
	expiresAt: row.expires_at,
	createdAt: row.created_at,
	data: JSON.parse(row.data ?? '{}'),
});

/**
 * Single-use links that make an account, or reset a password. Only the hash of a token is stored, and a new
 * invite or reset link replaces any earlier one for the same email.
 */
export function createInvites(database: Database, { days = 7 }: { days?: number } = {}) {
	const db = open(database);
	const deleteExpired = db.prepare('DELETE FROM invites WHERE expires_at <= ?');
	const byToken = db.prepare('SELECT * FROM invites WHERE token_hash = ? AND expires_at > ?');
	const byId = db.prepare('SELECT * FROM invites WHERE id = ?');
	const all = db.prepare('SELECT * FROM invites ORDER BY created_at DESC');
	const deleteFor = db.prepare('DELETE FROM invites WHERE email = ?');
	const insert = db.prepare('INSERT INTO invites (id, token_hash, email, user_id, created_by, expires_at, created_at, data) VALUES (?, ?, ?, ?, ?, ?, ?, ?)');
	const remove = db.prepare('DELETE FROM invites WHERE id = ?');

	return {
		/** A new invite. The token is returned this once, to be sent to the person. */
		async issue(email: string, data: Record<string, unknown>, { userId = null, createdBy = null }: { userId?: string | null; createdBy?: string | null } = {}) {
			const token = randomBytes(32).toString('base64url');
			const now = Date.now();
			const row: Row = {
				id: randomUUID(),
				email,
				user_id: userId,
				created_by: createdBy,
				expires_at: new Date(now + days * 86_400_000).toISOString(),
				created_at: new Date(now).toISOString(),
				data: JSON.stringify(data),
			};
			await deleteFor.run(email);
			await insert.run(row.id, hashToken(token), row.email, row.user_id, row.created_by, row.expires_at, row.created_at, row.data);
			return { invite: toInvite(row), token };
		},
		/** The invite a token belongs to, unless it has expired. */
		async find(token: string): Promise<Invite | undefined> {
			const row = (await byToken.get(hashToken(token), new Date().toISOString())) as Row | undefined;
			return row && toInvite(row);
		},
		async get(id: string): Promise<Invite | undefined> {
			const row = (await byId.get(id)) as Row | undefined;
			return row && toInvite(row);
		},
		/** The open invites, newest first; the expired ones are dropped. */
		async list(): Promise<Invite[]> {
			await deleteExpired.run(new Date().toISOString());
			return ((await all.all()) as Row[]).map(toInvite);
		},
		/** Takes an invite back. False when there is none with that id. */
		revoke: async (id: string) => (await remove.run(id)).changes > 0,
		/** Uses an invite up. */
		use: async (id: string) => (await remove.run(id)).changes > 0,
	};
}
