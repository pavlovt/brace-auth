import { randomBytes, randomUUID } from 'node:crypto';
import { hashToken } from './crypto.ts';
import { open, type Database } from './db.ts';

/** A key as it is listed: never the key itself, only the few characters that help someone tell theirs apart. */
export type ApiKey = {
	id: string;
	userId: string;
	name: string;
	/** The first characters of the key, such as `bk_3fQx`. */
	hint: string;
	/** What the app asked the key to carry, such as its scopes; opaque to the library. */
	data: Record<string, unknown>;
	createdAt: string;
	lastUsedAt: string | null;
	expiresAt: string | null;
};

type Row = { id: string; user_id: string; name: string; hint: string; data: string | null; created_at: string; last_used_at: string | null; expires_at: string | null };

const toKey = (row: Row): ApiKey => ({
	id: row.id,
	userId: row.user_id,
	name: row.name,
	hint: row.hint,
	data: JSON.parse(row.data ?? '{}'),
	createdAt: row.created_at,
	lastUsedAt: row.last_used_at,
	expiresAt: row.expires_at,
});

const keyFormat = /^bk_[A-Za-z0-9_-]{43}$/;

/**
 * Keys for programs that call the app in a user's name. A key is shown once, when it is made; only its hash is
 * stored, so a copy of the database can't be used. What a key may do is the app's: `data` carries it.
 */
export function createApiKeys(database: Database) {
	const db = open(database);
	const insert = db.prepare('INSERT INTO auth_api_keys (id, user_id, key_hash, name, hint, data, created_at, expires_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)');
	const byHash = db.prepare('SELECT * FROM auth_api_keys WHERE key_hash = ?');
	const ofUser = db.prepare('SELECT * FROM auth_api_keys WHERE user_id = ? ORDER BY created_at');
	const touch = db.prepare('UPDATE auth_api_keys SET last_used_at = ? WHERE id = ?');
	const remove = db.prepare('DELETE FROM auth_api_keys WHERE id = ?');
	const removeOf = db.prepare('DELETE FROM auth_api_keys WHERE id = ? AND user_id = ?');
	const removeAll = db.prepare('DELETE FROM auth_api_keys WHERE user_id = ?');

	return {
		/** A new key for the user. `key` is returned this once. Without `days` it does not expire. */
		async issue(userId: string, name: string, { days, data = {} }: { days?: number; data?: Record<string, unknown> } = {}): Promise<{ key: string; record: ApiKey }> {
			const key = `bk_${randomBytes(32).toString('base64url')}`;
			const now = Date.now();
			const row: Row = {
				id: randomUUID(),
				user_id: userId,
				name,
				hint: key.slice(0, 7),
				data: JSON.stringify(data),
				created_at: new Date(now).toISOString(),
				last_used_at: null,
				expires_at: days ? new Date(now + days * 86_400_000).toISOString() : null,
			};
			await insert.run(row.id, row.user_id, hashToken(key), row.name, row.hint, row.data, row.created_at, row.expires_at);
			return { key, record: toKey(row) };
		},
		/** The key's record, or undefined when it is unknown or expired. Notes when it was used, at most once a minute. */
		async verify(key: unknown): Promise<ApiKey | undefined> {
			if (typeof key !== 'string' || !keyFormat.test(key)) return undefined;
			const row = (await byHash.get(hashToken(key))) as Row | undefined;
			if (!row) return undefined;
			const now = Date.now();
			if (row.expires_at && Date.parse(row.expires_at) <= now) return undefined;
			if (!row.last_used_at || now - Date.parse(row.last_used_at) > 60_000) {
				row.last_used_at = new Date(now).toISOString();
				await touch.run(row.last_used_at, row.id);
			}
			return toKey(row);
		},
		list: async (userId: string): Promise<ApiKey[]> => ((await ofUser.all(userId)) as Row[]).map(toKey),
		/** Takes a key back. With `userId`, only when it is that user's. False when there is none. */
		revoke: async (id: string, userId: string | null = null) => (userId ? await removeOf.run(id, userId) : await remove.run(id)).changes > 0,
		revokeAll: async (userId: string) => void (await removeAll.run(userId)),
	};
}
