import { createHash } from 'node:crypto';
import type { Db } from './db.ts';

const maxEntries = 10_000;
const sweepBatch = 64;

/**
 * A limit on how often something may be done, per key, in memory. `hit` counts one go and says how many
 * seconds to wait when the key has used up its `max` in the window, or 0 when it may go ahead. For limiting
 * failures only, `blocked` asks without counting, `hit` is then called for each failure, and `clear` after a success.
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

/** A limit per key: what `createLimiter` gives, and what a limit kept somewhere else has to give. */
export type Limiter = {
	/** Counts one go. Seconds to wait when the key has used up its `max` in the window, or 0. */
	hit(key: string): number;
	/** The same answer without counting. */
	blocked(key: string): number;
	clear(key: string): void;
};

/** Makes the limiters of a router. `name` tells one limit from another, such as `login.email`. */
export type Limits = (name: string, options: { max: number; windowMs: number }) => Limiter;

/** The default: every limit in the memory of this process. A restart clears them, and each process has its own. */
export const memoryLimits: Limits = (_name, options) => createLimiter(options);

/**
 * Limits kept in the database, in the `auth_limits` table, so they outlast a restart and are shared by every process
 * that opens the same file. Give it to `createAuth` and `createPasskeys` as `limits`.
 */
export function databaseLimits(db: Db): Limits {
	const read = db.prepare('SELECT count, until FROM auth_limits WHERE key = ?');
	// one statement counts a go, or starts the window again when the old one has run out
	const count = db.prepare(
		`INSERT INTO auth_limits (key, count, until) VALUES (?, 1, ?)
		 ON CONFLICT (key) DO UPDATE SET
			count = CASE WHEN until <= ? THEN 1 ELSE count + 1 END,
			until = CASE WHEN until <= ? THEN excluded.until ELSE until END
		 RETURNING count, until`,
	);
	const remove = db.prepare('DELETE FROM auth_limits WHERE key = ?');
	const prune = db.prepare('DELETE FROM auth_limits WHERE until <= ?');
	let pruned = 0;
	// a key is whatever a request sent, such as an email: a long one is stored as its hash, so a row stays small
	const row = (name: string, key: string) => `${name}:${key.length > 100 ? createHash('sha256').update(key).digest('hex') : key}`;
	return (name, { max, windowMs }) => ({
		hit(key) {
			const now = Date.now();
			if (now - pruned > 60_000) {
				pruned = now;
				prune.run(now);
			}
			const found = count.get(row(name, key), now + windowMs, now, now) as { count: number; until: number };
			return found.count > max ? Math.ceil((found.until - now) / 1000) : 0;
		},
		blocked(key) {
			const now = Date.now();
			const found = read.get(row(name, key)) as { count: number; until: number } | undefined;
			return found && found.until > now && found.count >= max ? Math.ceil((found.until - now) / 1000) : 0;
		},
		clear(key) {
			remove.run(row(name, key));
		},
	});
}
