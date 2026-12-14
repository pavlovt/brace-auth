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
