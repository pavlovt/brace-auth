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
 * Makes the tables of the user realm. Every statement is `IF NOT EXISTS`. `users` has no columns of the app's own,
 * such as a role: add them with `ALTER TABLE users ADD COLUMN`, and name them in `createAuth`'s `columns`.
 * brace-cms makes the same tables itself, so for it this is only a reference and for the tests.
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
			backup_codes TEXT CHECK (backup_codes IS NULL OR json_valid(backup_codes))
		);
		CREATE TABLE IF NOT EXISTS sessions (
			token_hash TEXT PRIMARY KEY,
			user_id TEXT NOT NULL REFERENCES users (id) ON DELETE CASCADE,
			expires_at TEXT NOT NULL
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
}
