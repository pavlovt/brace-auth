import { createHash } from 'node:crypto';
import { open, type Database } from './db.ts';

const maxEntries = 10_000;
const sweepBatch = 64;

/**
 * A limit on how often something may be done, per key, in memory. `hit` counts one go and says how many
 * seconds to wait when the key has used up its `max` in the window, or 0 when it may go ahead. For limiting
 * a guess, `hit` counts the try before it is checked, so tries made at once cannot all get through, `undo` takes one
 * back when it was right, and `clear` forgets the key. `blocked` asks without counting.
 */
export function createLimiter({ max, windowMs }: { max: number; windowMs: number }) {
	const seen = new Map<string, { count: number; until: number }>();
	// Insertion order tracks creation (`until`), whereas `seen` is reordered by last-hit / active-block (LRU).
	const byCreated = new Set<string>();
	const drop = (key: string) => {
		seen.delete(key);
		byCreated.delete(key);
	};
	return {
		/** How many seconds until the key may try again, when it has used up its `max`; 0 otherwise. Counts nothing. */
		blocked(key: string): number {
			const now = Date.now();
			const entry = seen.get(key);
			if (!entry) return 0;
			if (entry.until <= now) {
				drop(key);
				return 0;
			}
			if (entry.count < max) return 0;
			// Refresh LRU order so an actively locked key is not evicted by unrelated traffic.
			seen.delete(key);
			seen.set(key, entry);
			return Math.ceil((entry.until - now) / 1000);
		},
		clear(key: string) {
			drop(key);
		},
		/** Takes one go back, for a try that was counted before it was known to be right. */
		undo(key: string) {
			const entry = seen.get(key);
			if (entry && --entry.count <= 0) drop(key);
		},
		hit(key: string): number {
			const now = Date.now();
			const entry = seen.get(key);
			if (!entry || entry.until <= now) {
				if (entry) drop(key);
				else if (seen.size >= maxEntries) {
					let checked = 0;
					for (const k of byCreated) {
						const old = seen.get(k);
						if (!old || old.until <= now) drop(k);
						if (++checked >= sweepBatch) break;
					}
					if (seen.size >= maxEntries) drop(seen.keys().next().value!);
				}
				seen.set(key, { count: 1, until: now + windowMs });
				byCreated.add(key);
				return 0;
			}
			entry.count++;
			// Refresh insertion order so active entries stay hot under bounded eviction.
			seen.delete(key);
			seen.set(key, entry);
			return entry.count > max ? Math.ceil((entry.until - now) / 1000) : 0;
		},
	};
}

/** A number, at once or later: a limit in memory answers at once, one in a database later. */
type Soon<T> = T | Promise<T>;

/** A limit per key: what `createLimiter` gives, and what a limit kept somewhere else has to give. */
export type Limiter = {
	/** Counts one go. Seconds to wait when the key has used up its `max` in the window, or 0. */
	hit(key: string): Soon<number>;
	/** The same answer without counting. */
	blocked(key: string): Soon<number>;
	/** Takes one go back. */
	undo(key: string): Soon<void>;
	clear(key: string): Soon<void>;
};

/** Makes the limiters of a router. `name` tells one limit from another, such as `login.email`. */
export type Limits = (name: string, options: { max: number; windowMs: number }) => Limiter;

/** The default: every limit in the memory of this process. A restart clears them, and each process has its own. */
export const memoryLimits: Limits = (_name, options) => createLimiter(options);

/**
 * Limits kept in the database, in the `auth_limits` table, so they outlast a restart and are shared by every process
 * that uses the same database. Give it to `createAuth` and `createPasskeys` as `limits`.
 */
export function databaseLimits(database: Database): Limits {
	const db = open(database);
	const read = db.prepare('SELECT hits, reset_at FROM auth_limits WHERE id = ?');
	// One statement counts a go, or starts the window again when the old one has run out. `hits` is set first: MySQL
	// gives a later assignment the new value of an earlier one, and `reset_at` must be read as it was.
	const counted = 'hits = CASE WHEN auth_limits.reset_at <= ? THEN 1 ELSE auth_limits.hits + 1 END, reset_at = CASE WHEN auth_limits.reset_at <= ? THEN ? ELSE auth_limits.reset_at END';
	const count = db.prepare(`INSERT INTO auth_limits (id, hits, reset_at) VALUES (?, 1, ?) ${db.dialect === 'mysql' ? `ON DUPLICATE KEY UPDATE ${counted}` : `ON CONFLICT (id) DO UPDATE SET ${counted} RETURNING hits, reset_at`}`);
	const back = db.prepare('UPDATE auth_limits SET hits = hits - 1 WHERE id = ? AND hits > 0');
	const remove = db.prepare('DELETE FROM auth_limits WHERE id = ?');
	const prune = db.prepare('DELETE FROM auth_limits WHERE reset_at <= ?');
	let pruned = 0;
	// a key is whatever a request sent, such as an email: a long one is stored as its hash, so a row stays small
	const row = (name: string, key: string) => `${name}:${key.length > 100 ? createHash('sha256').update(key).digest('hex') : key}`;
	type Row = { hits: number; reset_at: number | string } | undefined;
	// a big number is a string from Postgres
	const shaped = (found: Row) => found && { hits: Number(found.hits), resetAt: Number(found.reset_at) };
	const state = async (id: string) => shaped((await read.get(id)) as Row);
	/** Counts a go and says what the count is now. Each of several at once gets its own number. */
	const counting = async (id: string, now: number, windowMs: number) => {
		const values = [id, now + windowMs, now, now, now + windowMs];
		if (db.dialect !== 'mysql') return shaped((await count.get(...values)) as Row);
		// MySQL returns nothing from a statement that writes: the row stays locked until the count is read back
		return db.transaction(async () => {
			await count.run(...values);
			return state(id);
		});
	};
	return (name, { max, windowMs }) => ({
		async hit(key) {
			const now = Date.now();
			if (now - pruned > 60_000) {
				pruned = now;
				await prune.run(now);
			}
			const id = row(name, key);
			const found = await counting(id, now, windowMs);
			return found && found.hits > max ? Math.max(1, Math.ceil((found.resetAt - now) / 1000)) : 0;
		},
		async blocked(key) {
			const now = Date.now();
			const found = await state(row(name, key));
			return found && found.resetAt > now && found.hits >= max ? Math.ceil((found.resetAt - now) / 1000) : 0;
		},
		async undo(key) {
			await back.run(row(name, key));
		},
		async clear(key) {
			await remove.run(row(name, key));
		},
	});
}
