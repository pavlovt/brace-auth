import { randomBytes } from 'node:crypto';
import { hashToken } from './crypto.ts';
import { open, type Database } from './db.ts';

export type Ticket = { subjectId: string | null; email: string | null };

/**
 * What a login keeps between its two steps: the ticket the password step hands to the code step, and the challenge
 * a passkey answers. They are in the database, in `auth_tickets`, so the second step may reach another process than
 * the first. Only the hash of a value is stored, each lasts minutes, and taking one is a single statement that says
 * whether it was the one to do so.
 */
export function createTickets(database: Database) {
	const db = open(database);
	const insert = db.prepare('INSERT INTO auth_tickets (id_hash, kind, subject_id, email, expires_at) VALUES (?, ?, ?, ?, ?)');
	const peek = db.prepare('SELECT subject_id, email FROM auth_tickets WHERE id_hash = ? AND kind = ? AND expires_at > ?');
	const use = db.prepare('DELETE FROM auth_tickets WHERE id_hash = ? AND kind = ? AND expires_at > ?');
	const forget = db.prepare('DELETE FROM auth_tickets WHERE kind = ? AND subject_id = ?');
	const prune = db.prepare('DELETE FROM auth_tickets WHERE expires_at <= ?');
	let pruned = 0;

	const find = async (kind: string, value: unknown): Promise<Ticket | undefined> => {
		if (typeof value !== 'string' || !value) return undefined;
		const row = (await peek.get(hashToken(value), kind, new Date().toISOString())) as { subject_id: string | null; email: string | null } | undefined;
		return row && { subjectId: row.subject_id, email: row.email };
	};

	return {
		/** Keeps a value for some minutes, and returns it. Without `value` a new random one is made. */
		async keep(kind: string, subjectId: string | null, email: string | null, minutes: number, value?: string): Promise<string> {
			const now = Date.now();
			if (now - pruned > 60_000) {
				pruned = now;
				await prune.run(new Date(now).toISOString());
			}
			const ticket = value ?? randomBytes(32).toString('base64url');
			await insert.run(hashToken(ticket), kind, subjectId, email, new Date(now + minutes * 60_000).toISOString());
			return ticket;
		},
		/** What was kept with a value, without using it up; undefined when it is unknown, of another kind or expired. */
		find,
		/** Uses a value up, and says what was kept with it; undefined when it is unknown, used or expired. */
		async take(kind: string, value: unknown): Promise<Ticket | undefined> {
			const found = await find(kind, value);
			// of two that read it at once, only the one whose delete took the row has it
			return found && (await use.run(hashToken(value as string), kind, new Date().toISOString())).changes > 0 ? found : undefined;
		},
		/** Drops what is kept for an account. */
		revoke: async (kind: string, subjectId: string) => void (await forget.run(kind, subjectId)),
	};
}
