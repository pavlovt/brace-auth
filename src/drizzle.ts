// brace-auth on a Drizzle database: SQLite, Postgres or MySQL. The library's statements are plain SQL run through
// the Drizzle connection the app already has, so its transactions and its pool are the app's own.
import { AsyncLocalStorage } from 'node:async_hooks';
import { entityKind, sql, type SQL } from 'drizzle-orm';
import { sqlite, type Db, type Dialect, type SqlValue } from './db.ts';

/** What every Drizzle database has, as far as this needs it. */
type Runner = {
	execute?(query: SQL): Promise<unknown>;
	all?(query: SQL): unknown;
	run?(query: SQL): unknown;
	transaction(fn: (tx: Runner) => Promise<unknown>, config?: unknown): Promise<unknown>;
};

const adapters = new WeakMap<object, Db>();

const dialectOf = (db: any): Dialect | undefined => {
	const kind = String(db?.dialect?.constructor?.[entityKind] ?? '');
	return /sqlite/i.test(kind) ? 'sqlite' : /mysql|singlestore/i.test(kind) ? 'mysql' : /pg|postgres/i.test(kind) ? 'postgres' : undefined;
};

/** The statement as Drizzle takes it: the text as it is, and each `?` a value it binds its own way. */
function statement(text: string, params: SqlValue[]): SQL {
	const parts = text.split('?');
	if (parts.length - 1 !== params.length) throw new Error(`brace-auth: a statement has ${parts.length - 1} values to bind and was given ${params.length}`);
	const chunks: SQL[] = [];
	parts.forEach((part, i) => {
		chunks.push(sql.raw(part));
		// node-postgres and mysql2 take bytes as a Buffer
		if (i < params.length) chunks.push(sql`${params[i] instanceof Uint8Array ? Buffer.from(params[i] as Uint8Array) : params[i]}`);
	});
	return sql.join(chunks);
}

/** The rows of an answer, whichever driver gave it. */
const rowsOf = (result: any): Record<string, unknown>[] => {
	if (Array.isArray(result)) return Array.isArray(result[0]) ? result[0] : result.length && typeof result[0] === 'object' && 'affectedRows' in (result[0] ?? {}) ? [] : [...result];
	return Array.isArray(result?.rows) ? result.rows : [];
};

/** How many rows a statement changed, whichever driver ran it. */
const changesOf = (result: any): number => {
	// mysql2 answers with the header and the fields
	const header = Array.isArray(result) && result[0] && !Array.isArray(result[0]) && typeof result[0] === 'object' ? result[0] : result;
	return Number(header?.affectedRows ?? header?.rowCount ?? header?.rowsAffected ?? header?.changes ?? header?.meta?.changes ?? header?.count ?? 0);
};

/**
 * A `Db` for the library from a Drizzle database: give the result to `createAuth` and the other makers in place of a
 * connection. The same Drizzle database always gives the same `Db`. A SQLite database on a synchronous driver
 * (`node:sqlite`, better-sqlite3) is used through its own connection, as `sqlite()` does.
 */
export function fromDrizzle(drizzle: object): Db {
	const known = adapters.get(drizzle);
	if (known) return known;
	const db = drizzle as Runner & { resultKind?: string; $client?: any };
	const dialect = dialectOf(db);
	if (!dialect) throw new Error('brace-auth: fromDrizzle takes a Drizzle database of SQLite, Postgres or MySQL');

	let made: Db;
	if (dialect === 'sqlite' && db.resultKind === 'sync') {
		const client = db.$client;
		if (typeof client?.prepare !== 'function' || typeof client?.exec !== 'function') throw new Error('brace-auth: this SQLite driver has no connection to use; give the connection itself in place of the Drizzle database');
		made = sqlite(client);
	} else {
		// the transaction a statement belongs to, when it is made inside one
		const scope = new AsyncLocalStorage<Runner>();
		// SQLite has one writer, and a libSQL client may have one connection: a statement made while a transaction
		// is open would be refused, not kept waiting. So a transaction waits for the one before it and for the
		// statements on their way, and a statement waits for the transactions that were begun before it.
		const gated = dialect === 'sqlite';
		let last: Promise<unknown> = Promise.resolve();
		const onTheirWay = new Set<Promise<unknown>>();
		const run = async (text: string, params: SqlValue[], rows: boolean) => {
			const inside = scope.getStore();
			const query = statement(text, params);
			if (!gated) return (inside ?? db).execute!(query);
			if (inside) return rows ? inside.all!(query) : inside.run!(query);
			await last;
			const answer = Promise.resolve(rows ? db.all!(query) : db.run!(query));
			const done = () => void onTheirWay.delete(settled);
			const settled: Promise<void> = answer.then(done, done);
			onTheirWay.add(settled);
			return answer;
		};
		made = {
			dialect,
			all: async (text, params) => rowsOf(await run(text, params, true)),
			run: async (text, params) => ({ changes: changesOf(await run(text, params, false)) }),
			transaction<T>(fn: () => Promise<T>): Promise<T> {
				if (scope.getStore()) return fn();
				if (!gated) return db.transaction((tx) => scope.run(tx, fn)) as Promise<T>;
				const mine = last.then(async () => {
					await Promise.all(onTheirWay);
					return db.transaction((tx) => scope.run(tx, fn), { behavior: 'immediate' });
				});
				last = mine.catch(() => {});
				return mine as Promise<T>;
			},
		};
	}
	adapters.set(drizzle, made);
	return made;
}
