import { DatabaseSync } from 'node:sqlite';
import { expect, it } from 'vitest';
import { createApiKeys, createTables, missingColumns, tableStatements, upgradeTables } from '../src/index.ts';
import { createAuth } from '../src/hono.ts';

const options = { issuer: 'x', me: () => ({}), newAccount: () => ({}) };

it("leaves a table called api_keys alone when it is the app's own", async () => {
	const db = new DatabaseSync(':memory:');
	// as brace-cms has it: keys of its own, with other columns
	db.exec('CREATE TABLE api_keys (id TEXT PRIMARY KEY, name TEXT NOT NULL, prefix TEXT NOT NULL, key_hash TEXT NOT NULL, access TEXT NOT NULL)');
	db.prepare('INSERT INTO api_keys VALUES (?, ?, ?, ?, ?)').run('1', 'Site', 'bk_', 'hash', 'read');
	await createTables(db);
	expect(await missingColumns(db)).toEqual([]);
	await createAuth(db, options).ready;
	expect(db.prepare("SELECT name FROM pragma_table_info('api_keys')").all().map((column) => column.name)).toEqual(['id', 'name', 'prefix', 'key_hash', 'access']);
	expect(db.prepare('SELECT * FROM api_keys').all()).toHaveLength(1);
	expect(db.prepare('SELECT count(*) AS n FROM auth_api_keys').get()).toEqual({ n: 0 });
});

it('renames the api_keys of 0.4 and 0.5.0, with its keys', async () => {
	const db = new DatabaseSync(':memory:');
	// the tables as 0.5.0 made them
	for (const statement of tableStatements('sqlite')) db.exec(statement.replaceAll('auth_api_keys', 'api_keys'));
	db.prepare("INSERT INTO users (id, email, password_hash, created_at) VALUES ('u', 'ana@example.com', '', 'now')").run();
	db.prepare("INSERT INTO api_keys (id, user_id, key_hash, name, hint, data, created_at) VALUES ('k', 'u', 'hash', 'CI', 'abcd', '{}', 'now')").run();
	for (const run of [upgradeTables, upgradeTables, createTables]) await run(db);
	expect(db.prepare("SELECT count(*) AS n FROM sqlite_master WHERE name IN ('api_keys', 'api_keys_user')").get()).toEqual({ n: 0 });
	expect(db.prepare("SELECT count(*) AS n FROM sqlite_master WHERE name = 'auth_api_keys_user'").get()).toEqual({ n: 1 });
	expect((await createApiKeys(db).list('u')).map((key) => key.name)).toEqual(['CI']);
});
