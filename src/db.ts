/** What can be bound to a statement. Never a boolean: better-sqlite3 refuses those. */
export type SqlValue = string | number | bigint | null | Uint8Array;

/** The part of a SQLite connection the library uses. `node:sqlite` and better-sqlite3 both fit. */
export type Db = {
	prepare(sql: string): {
		run(...params: SqlValue[]): { changes: number | bigint };
		get(...params: SqlValue[]): unknown;
		all(...params: SqlValue[]): unknown[];
	};
	exec(sql: string): void;
};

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
 * Makes the tables of the user realm. Every statement is `IF NOT EXISTS`, and tables made by an earlier version get
 * the columns they lack, so it is safe to run at every start. `users` has no columns of the app's own, such as a role:
 * add them with `ALTER TABLE users ADD COLUMN`, and name them in `createAuth`'s `columns`.
 */
export function createTables(db: Db) {
	db.exec(`
		CREATE TABLE IF NOT EXISTS users (
			id TEXT PRIMARY KEY,
			email TEXT NOT NULL UNIQUE,
			password_hash TEXT NOT NULL,
			created_at TEXT NOT NULL,
			totp_secret TEXT,
			totp_enabled_at TEXT,
			totp_step INTEGER,
			backup_codes TEXT CHECK (backup_codes IS NULL OR json_valid(backup_codes)),
			banned_at TEXT,
			ban_reason TEXT
		);
		CREATE TABLE IF NOT EXISTS sessions (
			token_hash TEXT PRIMARY KEY,
			user_id TEXT NOT NULL REFERENCES users (id) ON DELETE CASCADE,
			expires_at TEXT NOT NULL,
			id TEXT,
			created_at TEXT,
			last_used_at TEXT,
			user_agent TEXT,
			address TEXT,
			impersonated_by TEXT
		);
		CREATE TABLE IF NOT EXISTS invites (
			id TEXT PRIMARY KEY,
			token_hash TEXT NOT NULL UNIQUE,
			email TEXT NOT NULL,
			user_id TEXT REFERENCES users (id) ON DELETE CASCADE,
			created_by TEXT,
			expires_at TEXT NOT NULL,
			created_at TEXT NOT NULL,
			data TEXT CHECK (data IS NULL OR json_valid(data))
		);
		CREATE TABLE IF NOT EXISTS auth_tokens (
			token_hash TEXT PRIMARY KEY,
			kind TEXT NOT NULL CHECK (kind IN ('reset', 'magic', 'verify', 'exchange')),
			subject TEXT NOT NULL CHECK (subject IN ('user', 'visitor')),
			subject_id TEXT NOT NULL,
			email TEXT NOT NULL,
			extra TEXT,
			expires_at TEXT NOT NULL,
			created_at TEXT NOT NULL
		);
		CREATE INDEX IF NOT EXISTS auth_tokens_subject ON auth_tokens (subject, subject_id);
		CREATE TABLE IF NOT EXISTS auth_flows (
			state_hash TEXT PRIMARY KEY,
			provider TEXT NOT NULL,
			audience TEXT NOT NULL,
			code_verifier TEXT NOT NULL,
			nonce TEXT NOT NULL,
			binding_hash TEXT NOT NULL,
			owner_id TEXT,
			return_to TEXT,
			expires_at TEXT NOT NULL
		);
		CREATE TABLE IF NOT EXISTS identities (
			provider TEXT NOT NULL,
			subject TEXT NOT NULL,
			owner TEXT NOT NULL CHECK (owner IN ('user', 'visitor')),
			owner_id TEXT NOT NULL,
			email TEXT,
			created_at TEXT NOT NULL,
			PRIMARY KEY (provider, subject, owner)
		);
		CREATE INDEX IF NOT EXISTS identities_owner ON identities (owner, owner_id);
		CREATE TABLE IF NOT EXISTS passkeys (
			credential_id TEXT PRIMARY KEY,
			user_id TEXT NOT NULL REFERENCES users (id) ON DELETE CASCADE,
			public_key BLOB NOT NULL,
			counter INTEGER NOT NULL,
			transports TEXT,
			name TEXT NOT NULL,
			created_at TEXT NOT NULL,
			last_used_at TEXT
		);
		CREATE INDEX IF NOT EXISTS passkeys_user ON passkeys (user_id);
	`);
	upgradeTables(db);
}

/** The columns that came after 0.3.0, by table. */
const added: Record<string, Record<string, string>> = {
	users: { banned_at: 'TEXT', ban_reason: 'TEXT' },
	sessions: { id: 'TEXT', created_at: 'TEXT', last_used_at: 'TEXT', user_agent: 'TEXT', address: 'TEXT', impersonated_by: 'TEXT' },
};

/** The columns that came after 0.3.0 and a database does not have yet, as `table.column`. */
export function missingColumns(db: Db): string[] {
	const missing: string[] = [];
	for (const [table, columns] of Object.entries(added)) {
		const have = new Set((db.prepare(`PRAGMA table_info(${table})`).all() as { name: string }[]).map((row) => row.name));
		for (const name of Object.keys(columns)) if (!have.has(name)) missing.push(`${table}.${name}`);
	}
	return missing;
}

/**
 * Brings tables made by an earlier version up to this one: adds the columns that are missing, makes the tables that
 * came later (`api_keys`, `auth_limits`), and gives the sessions that were open an id and a start. `createTables`
 * runs it, and it changes nothing when there is nothing to add.
 */
export function upgradeTables(db: Db) {
	for (const missing of missingColumns(db)) {
		const [table, name] = missing.split('.');
		db.exec(`ALTER TABLE ${table} ADD COLUMN ${name} ${added[table][name]}`);
	}
	db.exec(`
		UPDATE sessions SET id = lower(hex(randomblob(16))) WHERE id IS NULL;
		UPDATE sessions SET created_at = strftime('%Y-%m-%dT%H:%M:%fZ', expires_at, '-30 days') WHERE created_at IS NULL;
		CREATE TABLE IF NOT EXISTS api_keys (
			id TEXT PRIMARY KEY,
			user_id TEXT NOT NULL REFERENCES users (id) ON DELETE CASCADE,
			key_hash TEXT NOT NULL UNIQUE,
			name TEXT NOT NULL,
			hint TEXT NOT NULL,
			data TEXT CHECK (data IS NULL OR json_valid(data)),
			created_at TEXT NOT NULL,
			last_used_at TEXT,
			expires_at TEXT
		);
		CREATE INDEX IF NOT EXISTS api_keys_user ON api_keys (user_id);
		CREATE TABLE IF NOT EXISTS auth_limits (
			key TEXT PRIMARY KEY,
			count INTEGER NOT NULL,
			until INTEGER NOT NULL
		);
		CREATE UNIQUE INDEX IF NOT EXISTS sessions_id ON sessions (id);
		CREATE INDEX IF NOT EXISTS sessions_user ON sessions (user_id);
	`);
}
