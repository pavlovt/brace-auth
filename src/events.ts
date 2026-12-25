/** Who a router knows an account by. An app's own account type adds its columns, such as a role. */
export type Account = { id: string; email: string };

/** Something to write in the app's audit log. */
export type AuthEvent = {
	action: string;
	actor?: string;
	/** The kind of account the event is about, such as `users`. */
	realm?: string;
	subjectId?: string;
	details?: Record<string, unknown> | null;
	/** Kept even when nothing else about the request would be, such as a failed login. */
	always?: boolean;
};

/** Why an account is being made. */
export type NewAccount = { via: 'setup' } | { via: 'invite'; data: Record<string, unknown> } | { via: 'provider'; provider: string } | { via: 'signup' };
