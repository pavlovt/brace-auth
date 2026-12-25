import type { Db } from './db.ts';

/**
 * Runs `fn` inside a SQLite `BEGIN IMMEDIATE` transaction so cross-process check-then-write is atomic. Inside a
 * transaction the caller already began, `fn` runs as part of that one, which then decides whether it is kept.
 */
export function inTransaction<T>(db: Db, fn: () => T): T {
	try {
		db.exec('BEGIN IMMEDIATE');
	} catch (e) {
		if (/within a transaction/i.test(String((e as Error)?.message))) return fn();
		throw e;
	}
	try {
		const out = fn();
		db.exec('COMMIT');
		return out;
	} catch (e) {
		try {
			db.exec('ROLLBACK');
		} catch {}
		throw e;
	}
}
