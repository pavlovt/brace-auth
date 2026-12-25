// The library's tables as a Drizzle schema for MySQL, for an app that keeps its schema and migrations with Drizzle.
import type { ColumnBuilderBase } from 'drizzle-orm';
import { bigint, blob, index, int, mysqlTable, primaryKey, text, uniqueIndex, varchar } from 'drizzle-orm/mysql-core';

// everything is compared byte for byte, as SQLite and Postgres do it, which MySQL's usual collations do not
const id = (name: string) => varchar(name, { length: 64 }).charSet('ascii').collate('ascii_bin');
const longId = (name: string) => varchar(name, { length: 1024 }).charSet('ascii').collate('ascii_bin');
const string = (name: string) => varchar(name, { length: 255 }).charSet('utf8mb4').collate('utf8mb4_bin');

/**
 * The tables. `userColumns` are the app's own columns of `users`, such as a role; name them in `createAuth`'s
 * `columns` too. Spread the result into the schema drizzle-kit reads.
 */
export function authTables<T extends Record<string, ColumnBuilderBase> = {}>(userColumns: T = {} as T) {
	const users = mysqlTable('users', {
		id: id('id').primaryKey(),
		email: string('email').notNull().unique(),
		passwordHash: text('password_hash').notNull(),
		createdAt: string('created_at').notNull(),
		totpSecret: text('totp_secret'),
		totpEnabledAt: string('totp_enabled_at'),
		totpStep: int('totp_step'),
		backupCodes: text('backup_codes'),
		bannedAt: string('banned_at'),
		banReason: text('ban_reason'),
		...userColumns,
	});
	const userId = () =>
		id('user_id')
			.notNull()
			.references(() => users.id, { onDelete: 'cascade' });
	const sessions = mysqlTable(
		'sessions',
		{
			tokenHash: id('token_hash').primaryKey(),
			userId: userId(),
			expiresAt: string('expires_at').notNull(),
			id: id('id'),
			createdAt: string('created_at'),
			lastUsedAt: string('last_used_at'),
			userAgent: string('user_agent'),
			address: string('address'),
			impersonatedBy: id('impersonated_by'),
		},
		(t) => [uniqueIndex('sessions_id').on(t.id), index('sessions_user').on(t.userId)],
	);
	const invites = mysqlTable('invites', {
		id: id('id').primaryKey(),
		tokenHash: id('token_hash').notNull().unique(),
		email: string('email').notNull(),
		userId: id('user_id').references(() => users.id, { onDelete: 'cascade' }),
		createdBy: string('created_by'),
		expiresAt: string('expires_at').notNull(),
		createdAt: string('created_at').notNull(),
		data: text('data'),
	});
	const authTokens = mysqlTable(
		'auth_tokens',
		{
			tokenHash: id('token_hash').primaryKey(),
			kind: string('kind').notNull(),
			subject: string('subject').notNull(),
			subjectId: string('subject_id').notNull(),
			email: string('email').notNull(),
			extra: text('extra'),
			expiresAt: string('expires_at').notNull(),
			createdAt: string('created_at').notNull(),
		},
		(t) => [index('auth_tokens_subject').on(t.subject, t.subjectId)],
	);
	const authFlows = mysqlTable('auth_flows', {
		stateHash: id('state_hash').primaryKey(),
		provider: string('provider').notNull(),
		audience: string('audience').notNull(),
		codeVerifier: text('code_verifier').notNull(),
		nonce: text('nonce').notNull(),
		bindingHash: id('binding_hash').notNull(),
		ownerId: id('owner_id'),
		returnTo: text('return_to'),
		expiresAt: string('expires_at').notNull(),
	});
	const identities = mysqlTable(
		'identities',
		{
			provider: string('provider').notNull(),
			subject: string('subject').notNull(),
			owner: string('owner').notNull(),
			ownerId: id('owner_id').notNull(),
			email: string('email'),
			createdAt: string('created_at').notNull(),
		},
		(t) => [primaryKey({ columns: [t.provider, t.subject, t.owner] }), index('identities_owner').on(t.owner, t.ownerId)],
	);
	const passkeys = mysqlTable(
		'passkeys',
		{
			credentialId: longId('credential_id').primaryKey(),
			userId: userId(),
			publicKey: blob('public_key').notNull(),
			counter: bigint('counter', { mode: 'number' }).notNull(),
			transports: text('transports'),
			name: string('name').notNull(),
			createdAt: string('created_at').notNull(),
			lastUsedAt: string('last_used_at'),
		},
		(t) => [index('passkeys_user').on(t.userId)],
	);
	const apiKeys = mysqlTable(
		'auth_api_keys',
		{
			id: id('id').primaryKey(),
			userId: userId(),
			keyHash: id('key_hash').notNull().unique(),
			name: string('name').notNull(),
			hint: string('hint').notNull(),
			data: text('data'),
			createdAt: string('created_at').notNull(),
			lastUsedAt: string('last_used_at'),
			expiresAt: string('expires_at'),
		},
		(t) => [index('auth_api_keys_user').on(t.userId)],
	);
	const authTickets = mysqlTable(
		'auth_tickets',
		{
			idHash: id('id_hash').primaryKey(),
			kind: string('kind').notNull(),
			subjectId: id('subject_id'),
			email: string('email'),
			expiresAt: string('expires_at').notNull(),
		},
		(t) => [index('auth_tickets_subject').on(t.subjectId)],
	);
	const authLimits = mysqlTable('auth_limits', {
		id: string('id').primaryKey(),
		hits: int('hits').notNull(),
		resetAt: bigint('reset_at', { mode: 'number' }).notNull(),
	});
	return { users, sessions, invites, authTokens, authFlows, identities, passkeys, apiKeys, authTickets, authLimits };
}
