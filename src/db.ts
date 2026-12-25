import { AsyncLocalStorage } from 'node:async_hooks';

/** What can be bound to a statement. Never a boolean: better-sqlite3 refuses those. */
export type SqlValue = string | number | bigint | null | Uint8Array;

export type Dialect = 'sqlite' | 'postgres' | 'mysql';

/**
 * What the library needs of a database. Statements are written with `?` for each value, in the SQL the three
 * dialects share; an adapter for Postgres numbers them. `sqlite()` makes one from a SQLite connection, and
 * `fromDrizzle()` of `brace-auth/drizzle` from a Drizzle database of any of the three.
 */
export type Db = {
	dialect: Dialect;
	/** The rows of a statement. */
	all(sql: string, params: SqlValue[]): Promise<Record<string, unknown>[]>;
	/** Runs a statement that changes rows, and says how many. */
	run(sql: string, params: SqlValue[]): Promise<{ changes: number }>;
	/**
	 * Runs `fn` in a transaction: kept when it returns, undone when it throws. Every statement made through this same
	 * `Db` while `fn` runs is part of it, and a transaction asked for inside one is part of the outer one.
	 */
	transaction<T>(fn: () => Promise<T>): Promise<T>;
};

/** A synchronous SQLite connection: `node:sqlite`'s `DatabaseSync` and better-sqlite3's `Database` both fit. */
export type SqliteConnection = {
	prepare(sql: string): {
		run(...params: any[]): { changes: number | bigint };
		all(...params: any[]): unknown[];
	};
	exec(sql: string): void;
};

/** What the routers and stores take: a `Db`, or a SQLite connection, which is wrapped with `sqlite()`. */
export type Database = Db | SqliteConnection;

const adapters = new WeakMap<object, Db>();
// The transaction that is running on a SQLite connection of this process, and what resolves when it ends. One for
// all of them: a second connection to the same file would otherwise wait for the first without letting it go on.
const scope = new AsyncLocalStorage<symbol>();
let active: symbol | null = null;
let ended: Promise<void> | null = null;

/**
 * A `Db` on a synchronous SQLite connection. While a transaction of the library runs, every other statement made
 * through the library waits for it to end, so nothing slips into it. A transaction awaits nothing but the database,
 * so it is over before the process turns to anything else.
 */
export function sqlite(connection: SqliteConnection): Db {
	const known = adapters.get(connection);
	if (known) return known;

	const statements = new Map<string, ReturnType<SqliteConnection['prepare']>>();
	const prepared = (sql: string) => {
		let statement = statements.get(sql);
		if (!statement) {
			statement = connection.prepare(sql);
			// the app's own columns make the statements differ, but not without end
			if (statements.size < 500) statements.set(sql, statement);
		}
		return statement;
	};
	const db: Db = {
		dialect: 'sqlite',
		async all(sql, params) {
			// checked again after every wait, and then run without a gap, so nothing slips into someone's transaction
			while (active && scope.getStore() !== active) await ended;
			return prepared(sql).all(...params) as Record<string, unknown>[];
		},
		async run(sql, params) {
			while (active && scope.getStore() !== active) await ended;
			return { changes: Number(prepared(sql).run(...params).changes) };
		},
		async transaction(fn) {
			if (active && scope.getStore() === active) return fn();
			while (active) await ended;
			const mine = Symbol('transaction');
			let end!: () => void;
			active = mine;
			ended = new Promise<void>((resolve) => (end = resolve));
			let began = false;
			try {
				try {
					connection.exec('BEGIN IMMEDIATE');
					began = true;
				} catch (e) {
					// the app began one on the connection itself: this is part of it, and the app decides whether it is kept
					if (!/within a transaction/i.test(String((e as Error)?.message))) throw e;
				}
				const out = await scope.run(mine, fn);
				if (began) connection.exec('COMMIT');
				return out;
			} catch (e) {
				if (began) {
					try {
						connection.exec('ROLLBACK');
					} catch {}
				}
				throw e;
			} finally {
				active = null;
				ended = null;
				end();
			}
		},
	};
	adapters.set(connection, db);
	return db;
}

/** A statement to run with values, in or out of a transaction. */
export type Statement = {
	/** The first row, or undefined. */
	get(...params: SqlValue[]): Promise<unknown>;
	all(...params: SqlValue[]): Promise<unknown[]>;
	run(...params: SqlValue[]): Promise<{ changes: number }>;
};

/** A `Db` with what the library's own code is written against. */
export type Store = Db & { prepare(sql: string): Statement };

/** The store of a database: the `Db` itself, or the adapter of a SQLite connection. */
export function open(database: Database): Store {
	const db = 'dialect' in database ? database : sqlite(database);
	return {
		dialect: db.dialect,
		all: (sql, params) => db.all(sql, params),
		run: (sql, params) => db.run(sql, params),
		transaction: (fn) => db.transaction(fn),
		prepare: (sql) => ({
			get: async (...params) => (await db.all(sql, params))[0],
			all: (...params) => db.all(sql, params),
			run: (...params) => db.run(sql, params),
		}),
	};
}

/**
 * Makes whoever else asks for the same lock wait until this transaction ends, so a check and what follows from it
 * cannot run twice at once. SQLite needs none: its transactions run one at a time.
 */
export async function lock(db: Db, name: string) {
	if (db.dialect === 'sqlite') return;
	// a row of its own among the limits, which never runs out; taking it for writing is the lock
	const row = 'INSERT INTO auth_limits (id, hits, reset_at) VALUES (?, 0, 253402300800000)';
	await db.run(db.dialect === 'mysql' ? `${row} ON DUPLICATE KEY UPDATE hits = hits` : `${row} ON CONFLICT (id) DO UPDATE SET hits = auth_limits.hits`, [`lock:${name}`]);
}

/** A refusal thrown inside a transaction, so what the transaction did is undone, and answered outside it. */
export class Refused extends Error {
	constructor(
		readonly error: string,
		readonly status: 400 | 401 | 403 | 404 | 409,
	) {
		super(error);
	}
}

/**
 * One kind of account and where its rows live: the tables, the column that points from a passkey to its
 * account, the subject name in `auth_tokens` and `identities`, and how its audit events are named.
 */
export type Realm = {
	accounts: string;
	sessions: string;
	passkeys: string;
	idColumn: string;
	subject: string;
	event: { prefix: string; realm: string };
};

/** The admin users of brace-cms. */
export const userRealm: Realm = {
	accounts: 'users',
	sessions: 'sessions',
	passkeys: 'passkeys',
	idColumn: 'user_id',
	subject: 'user',
	event: { prefix: 'auth', realm: 'users' },
};

/**
 * The kinds of column. `id` is an id, a hash or a token; `longId` is a passkey's id, which can be long; `string` is
 * a short text that may be indexed, such as an email; `text` is any text.
 */
export type ColumnKind = 'id' | 'longId' | 'string' | 'text' | 'integer' | 'bigint' | 'blob';
export type TableColumn = { name: string; kind: ColumnKind; required?: boolean; primary?: boolean; unique?: boolean; references?: string };
export type TableShape = { name: string; columns: TableColumn[]; primary?: string[]; indexes?: Record<string, { columns: string[]; unique?: boolean }> };

const column = (name: string, kind: ColumnKind, flags: Omit<TableColumn, 'name' | 'kind'> = {}): TableColumn => ({ name, kind, ...flags });
const required = { required: true };

/**
 * The tables, said once for the three dialects. Times are ISO strings, which sort as they read, and JSON is text.
 * The Drizzle schemas of `brace-auth/drizzle` say the same; a test keeps the two alike.
 */
export const tables: TableShape[] = [
	{
		name: 'users',
		columns: [
			column('id', 'id', { primary: true }),
			column('email', 'string', { required: true, unique: true }),
			column('password_hash', 'text', required),
			column('created_at', 'string', required),
			column('totp_secret', 'text'),
			column('totp_enabled_at', 'string'),
			column('totp_step', 'integer'),
			column('backup_codes', 'text'),
			column('banned_at', 'string'),
			column('ban_reason', 'text'),
		],
	},
	{
		name: 'sessions',
		columns: [
			column('token_hash', 'id', { primary: true }),
			column('user_id', 'id', { required: true, references: 'users' }),
			column('expires_at', 'string', required),
			column('id', 'id'),
			column('created_at', 'string'),
			column('last_used_at', 'string'),
			column('user_agent', 'string'),
			column('address', 'string'),
			column('impersonated_by', 'id'),
		],
		indexes: { sessions_id: { columns: ['id'], unique: true }, sessions_user: { columns: ['user_id'] } },
	},
	{
		name: 'invites',
		columns: [
			column('id', 'id', { primary: true }),
			column('token_hash', 'id', { required: true, unique: true }),
			column('email', 'string', required),
			column('user_id', 'id', { references: 'users' }),
			column('created_by', 'string'),
			column('expires_at', 'string', required),
			column('created_at', 'string', required),
			column('data', 'text'),
		],
	},
	{
		name: 'auth_tokens',
		columns: [
			column('token_hash', 'id', { primary: true }),
			column('kind', 'string', required),
			column('subject', 'string', required),
			column('subject_id', 'string', required),
			column('email', 'string', required),
			column('extra', 'text'),
			column('expires_at', 'string', required),
			column('created_at', 'string', required),
		],
		indexes: { auth_tokens_subject: { columns: ['subject', 'subject_id'] } },
	},
	{
		name: 'auth_flows',
		columns: [
			column('state_hash', 'id', { primary: true }),
			column('provider', 'string', required),
			column('audience', 'string', required),
			column('code_verifier', 'text', required),
			column('nonce', 'text', required),
			column('binding_hash', 'id', required),
			column('owner_id', 'id'),
			column('return_to', 'text'),
			column('expires_at', 'string', required),
		],
	},
	{
		name: 'identities',
		columns: [
			column('provider', 'string', required),
			column('subject', 'string', required),
			column('owner', 'string', required),
			column('owner_id', 'id', required),
			column('email', 'string'),
			column('created_at', 'string', required),
		],
		primary: ['provider', 'subject', 'owner'],
		indexes: { identities_owner: { columns: ['owner', 'owner_id'] } },
	},
	{
		name: 'passkeys',
		columns: [
			column('credential_id', 'longId', { primary: true }),
			column('user_id', 'id', { required: true, references: 'users' }),
			column('public_key', 'blob', required),
			// a WebAuthn counter is an unsigned 32-bit number, more than INTEGER holds on Postgres and MySQL
			column('counter', 'bigint', required),
			column('transports', 'text'),
			column('name', 'string', required),
			column('created_at', 'string', required),
			column('last_used_at', 'string'),
		],
		indexes: { passkeys_user: { columns: ['user_id'] } },
	},
	{
		// not `api_keys`: an app with keys of its own is likely to have a table of that name
		name: 'auth_api_keys',
		columns: [
			column('id', 'id', { primary: true }),
			column('user_id', 'id', { required: true, references: 'users' }),
			column('key_hash', 'id', { required: true, unique: true }),
			column('name', 'string', required),
			column('hint', 'string', required),
			column('data', 'text'),
			column('created_at', 'string', required),
			column('last_used_at', 'string'),
			column('expires_at', 'string'),
		],
		indexes: { auth_api_keys_user: { columns: ['user_id'] } },
	},
	{
		// what a login keeps between its two steps: the ticket of the code step, and the challenge of a passkey
		name: 'auth_tickets',
		columns: [
			column('id_hash', 'id', { primary: true }),
			column('kind', 'string', required),
			column('subject_id', 'id'),
			column('email', 'string'),
			column('expires_at', 'string', required),
		],
		indexes: { auth_tickets_subject: { columns: ['subject_id'] } },
	},
	{
		name: 'auth_limits',
		columns: [column('id', 'string', { primary: true }), column('hits', 'integer', required), column('reset_at', 'bigint', required)],
	},
];

const types: Record<Dialect, Record<ColumnKind, string>> = {
	sqlite: { id: 'TEXT', longId: 'TEXT', string: 'TEXT', text: 'TEXT', integer: 'INTEGER', bigint: 'INTEGER', blob: 'BLOB' },
	postgres: { id: 'TEXT', longId: 'TEXT', string: 'TEXT', text: 'TEXT', integer: 'INTEGER', bigint: 'BIGINT', blob: 'BYTEA' },
	// Everything is compared byte for byte, as SQLite and Postgres do it. MySQL's usual collations are not: to them
	// an email with an accent is the same as one without, which would give every email many names for the same lock.
	mysql: {
		id: 'VARCHAR(64) CHARACTER SET ascii COLLATE ascii_bin',
		longId: 'VARCHAR(1024) CHARACTER SET ascii COLLATE ascii_bin',
		string: 'VARCHAR(255) CHARACTER SET utf8mb4 COLLATE utf8mb4_bin',
		text: 'TEXT',
		integer: 'INT',
		bigint: 'BIGINT',
		blob: 'BLOB',
	},
};

/** The type of a kind of column in a dialect, as `createTables` writes it. */
export const columnType = (dialect: Dialect, kind: ColumnKind) => types[dialect][kind];

/** The statements that make the tables in a dialect, each safe to run when its table is there. */
export function tableStatements(dialect: Dialect): string[] {
	const out: string[] = [];
	for (const table of tables) {
		const references: string[] = [];
		const lines = table.columns.map((c) => {
			const reference = c.references ? `REFERENCES ${c.references} (id) ON DELETE CASCADE` : '';
			// MySQL takes a reference only as a constraint of the table
			if (reference && dialect === 'mysql') references.push(`FOREIGN KEY (${c.name}) ${reference}`);
			return [c.name, types[dialect][c.kind], c.primary ? 'PRIMARY KEY' : '', c.required && !c.primary ? 'NOT NULL' : '', c.unique ? 'UNIQUE' : '', dialect === 'mysql' ? '' : reference]
				.filter(Boolean)
				.join(' ');
		});
		if (table.primary) lines.push(`PRIMARY KEY (${table.primary.join(', ')})`);
		lines.push(...references);
		const indexes = Object.entries(table.indexes ?? {});
		// and has no CREATE INDEX IF NOT EXISTS, so its indexes are made with the table
		if (dialect === 'mysql') for (const [name, index] of indexes) lines.push(`${index.unique ? 'UNIQUE ' : ''}INDEX ${name} (${index.columns.join(', ')})`);
		out.push(`CREATE TABLE IF NOT EXISTS ${table.name} (\n\t${lines.join(',\n\t')}\n)`);
		if (dialect !== 'mysql') {
			for (const [name, index] of indexes) out.push(`CREATE ${index.unique ? 'UNIQUE ' : ''}INDEX IF NOT EXISTS ${name} ON ${table.name} (${index.columns.join(', ')})`);
		}
	}
	return out;
}

/** The names of the columns a table has; none when there is no such table. */
async function columnsOf(db: Db, table: string): Promise<Set<string>> {
	const rows =
		db.dialect === 'sqlite'
			? await db.all(`SELECT name FROM pragma_table_info('${table}')`, [])
			: await db.all(`SELECT column_name AS name FROM information_schema.columns WHERE table_name = ? AND table_schema = ${db.dialect === 'mysql' ? 'DATABASE()' : 'current_schema()'}`, [table]);
	return new Set(rows.map((row) => String(row.name)));
}

/** The columns the library needs and a database does not have, as `table.column`. Empty when it is ready. */
export async function missingColumns(database: Database): Promise<string[]> {
	const db = open(database);
	const missing: string[] = [];
	for (const table of tables) {
		const have = await columnsOf(db, table.name);
		for (const c of table.columns) if (!have.has(c.name)) missing.push(`${table.name}.${c.name}`);
	}
	return missing;
}

/**
 * Makes the tables of the user realm, and brings tables made by an earlier version up to this one, so it is safe to
 * run at every start. `users` has no columns of the app's own, such as a role: add them with
 * `ALTER TABLE users ADD COLUMN`, and name them in `createAuth`'s `columns`. An app that keeps its schema with
 * Drizzle uses the tables of `brace-auth/drizzle` and its own migrations instead.
 */
export async function createTables(database: Database) {
	const db = open(database);
	await upgradeTables(db);
	for (const statement of tableStatements(db.dialect)) await db.run(statement, []);
}

/**
 * Brings tables made by an earlier version up to this one: adds the columns that are missing, makes the tables that
 * came later, and gives the sessions that were open an id and a start. It changes nothing when there is nothing to
 * add, and makes nothing in a database that has no `users` table yet. For an app that makes the tables itself;
 * `createTables` runs it.
 */
export async function upgradeTables(database: Database) {
	const db = open(database);
	if (!(await columnsOf(db, 'users')).size) return;
	// 0.4 kept its limits another way; they are only counts, so the table is made anew
	if ((await columnsOf(db, 'auth_limits')).has('key')) await db.run('DROP TABLE auth_limits', []);
	// 0.4 and 0.5.0 called the table of API keys `api_keys`, a name an app may have used itself: only a table with
	// the library's own columns is taken for it
	const oldKeys = await columnsOf(db, 'api_keys');
	if (['user_id', 'key_hash', 'hint', 'data'].every((name) => oldKeys.has(name)) && !(await columnsOf(db, 'auth_api_keys')).size) {
		await db.run('ALTER TABLE api_keys RENAME TO auth_api_keys', []);
		if (db.dialect !== 'mysql') await db.run('DROP INDEX IF EXISTS api_keys_user', []);
	}
	const statements = tableStatements(db.dialect);
	for (const table of tables) {
		const have = await columnsOf(db, table.name);
		if (!have.size) {
			// a table that came later; the one it points to is there
			for (const statement of statements) if (statement.includes(` ${table.name} (`)) await db.run(statement, []);
			continue;
		}
		for (const c of table.columns) if (!have.has(c.name)) await db.run(`ALTER TABLE ${table.name} ADD COLUMN ${c.name} ${types[db.dialect][c.kind]}`, []);
	}
	if (db.dialect === 'sqlite') {
		await db.run('UPDATE sessions SET id = lower(hex(randomblob(16))) WHERE id IS NULL', []);
		await db.run("UPDATE sessions SET created_at = strftime('%Y-%m-%dT%H:%M:%fZ', expires_at, '-30 days') WHERE created_at IS NULL", []);
		for (const statement of statements) if (statement.includes(' INDEX ')) await db.run(statement, []);
	}
}
