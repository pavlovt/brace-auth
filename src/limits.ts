/**
 * A limit on how often something may be done, per key, in memory. `hit` counts one go and says how many
 * seconds to wait when the key has used up its `max` in the window, or 0 when it may go ahead. For limiting
 * failures only, `blocked` asks without counting, `hit` is then called for each failure, and `clear` after a success.
 */
export function createLimiter({ max, windowMs }: { max: number; windowMs: number }) {
	const seen = new Map<string, { count: number; until: number }>();
	return {
		/** How many seconds until the key may try again, when it has used up its `max`; 0 otherwise. Counts nothing. */
		blocked(key: string): number {
			const now = Date.now();
			const entry = seen.get(key);
			return entry && entry.until > now && entry.count >= max ? Math.ceil((entry.until - now) / 1000) : 0;
		},
		clear(key: string) {
			seen.delete(key);
		},
		hit(key: string): number {
			const now = Date.now();
			if (seen.size > 10_000) for (const [k, old] of seen) if (old.until <= now) seen.delete(k);
			const entry = seen.get(key);
			if (!entry || entry.until <= now) {
				seen.set(key, { count: 1, until: now + windowMs });
				return 0;
			}
			entry.count++;
			return entry.count > max ? Math.ceil((entry.until - now) / 1000) : 0;
		},
	};
}
