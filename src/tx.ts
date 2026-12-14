import type { Db } from './db.ts';

/** Runs `fn` inside a SQLite `BEGIN IMMEDIATE` transaction so cross-process check-then-write is atomic. */
export function inTransaction<T>(db: Db, fn: () => T): T {
	db.exec('BEGIN IMMEDIATE');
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
