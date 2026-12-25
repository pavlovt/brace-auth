// The library's tables as a Drizzle schema for SQLite, for an app that keeps its schema and migrations with Drizzle.
import type { ColumnBuilderBase } from 'drizzle-orm';
import { blob, index, integer, primaryKey, sqliteTable, text, uniqueIndex } from 'drizzle-orm/sqlite-core';

/**
 * The tables. `userColumns` are the app's own columns of `users`, such as a role; name them in `createAuth`'s
 * `columns` too. Spread the result into the schema drizzle-kit reads.
 */
export function authTables<T extends Record<string, ColumnBuilderBase> = {}>(userColumns: T = {} as T) {
	const users = sqliteTable('users', {
		id: text('id').primaryKey(),
		email: text('email').notNull().unique(),
		passwordHash: text('password_hash').notNull(),
		createdAt: text('created_at').notNull(),
		totpSecret: text('totp_secret'),
		totpEnabledAt: text('totp_enabled_at'),
		totpStep: integer('totp_step'),
		backupCodes: text('backup_codes'),
		bannedAt: text('banned_at'),
		banReason: text('ban_reason'),
		...userColumns,
	});
	const userId = () =>
		text('user_id')
			.notNull()
			.references(() => users.id, { onDelete: 'cascade' });
	const sessions = sqliteTable(
		'sessions',
		{
			tokenHash: text('token_hash').primaryKey(),
			userId: userId(),
			expiresAt: text('expires_at').notNull(),
			id: text('id'),
			createdAt: text('created_at'),
			lastUsedAt: text('last_used_at'),
			userAgent: text('user_agent'),
			address: text('address'),
			impersonatedBy: text('impersonated_by'),
		},
		(t) => [uniqueIndex('sessions_id').on(t.id), index('sessions_user').on(t.userId)],
	);
	const invites = sqliteTable('invites', {
		id: text('id').primaryKey(),
		tokenHash: text('token_hash').notNull().unique(),
		email: text('email').notNull(),
		userId: text('user_id').references(() => users.id, { onDelete: 'cascade' }),
		createdBy: text('created_by'),
		expiresAt: text('expires_at').notNull(),
		createdAt: text('created_at').notNull(),
		data: text('data'),
	});
	const authTokens = sqliteTable(
		'auth_tokens',
		{
			tokenHash: text('token_hash').primaryKey(),
			kind: text('kind').notNull(),
			subject: text('subject').notNull(),
			subjectId: text('subject_id').notNull(),
			email: text('email').notNull(),
			extra: text('extra'),
			expiresAt: text('expires_at').notNull(),
			createdAt: text('created_at').notNull(),
		},
		(t) => [index('auth_tokens_subject').on(t.subject, t.subjectId)],
	);
	const authFlows = sqliteTable('auth_flows', {
		stateHash: text('state_hash').primaryKey(),
		provider: text('provider').notNull(),
		audience: text('audience').notNull(),
		codeVerifier: text('code_verifier').notNull(),
		nonce: text('nonce').notNull(),
		bindingHash: text('binding_hash').notNull(),
		ownerId: text('owner_id'),
		returnTo: text('return_to'),
		expiresAt: text('expires_at').notNull(),
	});
	const identities = sqliteTable(
		'identities',
		{
			provider: text('provider').notNull(),
			subject: text('subject').notNull(),
			owner: text('owner').notNull(),
			ownerId: text('owner_id').notNull(),
			email: text('email'),
			createdAt: text('created_at').notNull(),
		},
		(t) => [primaryKey({ columns: [t.provider, t.subject, t.owner] }), index('identities_owner').on(t.owner, t.ownerId)],
	);
	const passkeys = sqliteTable(
		'passkeys',
		{
			credentialId: text('credential_id').primaryKey(),
			userId: userId(),
			publicKey: blob('public_key', { mode: 'buffer' }).notNull(),
			counter: integer('counter').notNull(),
			transports: text('transports'),
			name: text('name').notNull(),
			createdAt: text('created_at').notNull(),
			lastUsedAt: text('last_used_at'),
		},
		(t) => [index('passkeys_user').on(t.userId)],
	);
	const apiKeys = sqliteTable(
		'auth_api_keys',
		{
			id: text('id').primaryKey(),
			userId: userId(),
			keyHash: text('key_hash').notNull().unique(),
			name: text('name').notNull(),
			hint: text('hint').notNull(),
			data: text('data'),
			createdAt: text('created_at').notNull(),
			lastUsedAt: text('last_used_at'),
			expiresAt: text('expires_at'),
		},
		(t) => [index('auth_api_keys_user').on(t.userId)],
	);
	const authTickets = sqliteTable(
		'auth_tickets',
		{
			idHash: text('id_hash').primaryKey(),
			kind: text('kind').notNull(),
			subjectId: text('subject_id'),
			email: text('email'),
			expiresAt: text('expires_at').notNull(),
		},
		(t) => [index('auth_tickets_subject').on(t.subjectId)],
	);
	const authLimits = sqliteTable('auth_limits', {
		id: text('id').primaryKey(),
		hits: integer('hits').notNull(),
		resetAt: integer('reset_at').notNull(),
	});
	return { users, sessions, invites, authTokens, authFlows, identities, passkeys, apiKeys, authTickets, authLimits };
}
