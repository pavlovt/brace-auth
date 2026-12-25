# Admin

What an admin of your app does to other people's accounts. Who is an admin is your app's to say, so these are
functions of `auth`, not routes: call them from routes of your own, behind your own check.

```ts
app.post('/admin/users/:id/ban', async (c) => {
  const admin = await auth.userOf(c);
  if (admin?.role !== 'admin') return c.json({ error: 'forbidden' }, 403);
  await auth.ban(c.req.param('id'), 'spam');
  return c.body(null, 204);
});
```

Every one of them returns a promise. None of them writes to [`onEvent`](hooks.md#oneventc-event) except
`impersonate`; log the rest where you call them.

## Banning

| Member | Does |
| --- | --- |
| `ban(userId, reason?)` | Ends the account's sessions, and the ones it began as other users, and shuts it out. `false` when there is no such account |
| `unban(userId)` | Lets it in again |
| `banned(userId)` | `{ at, reason }`, or `null` |

A banned account cannot sign in by any way: a right password answers `403 banned`, and so do a magic link, a sign-in
code, a passkey and a provider. A wrong password still answers `401 invalid_credentials`, so the ban is told only to
someone who knows the password. Its [API keys](api-keys.md) stop working, and work again after `unban`.

The ban is in the columns `banned_at` and `ban_reason` of `users`.

## Sessions of a user

| Member | Does |
| --- | --- |
| `sessions(userId)` | The open sessions, newest first, as in [`GET /sessions`](sessions.md#the-sessions-of-an-account), with `userId` and without `current` |
| `revokeSession(id, userId?)` | Ends one, by its id |
| `revokeOtherSessions(userId)` | Ends all of them, and any login that was waiting for its code |

A changed role needs none of them: the account is read on every request. To shut someone out, ban the account.

## Signing in as a user

`impersonate` makes a short session as another user, to see what they see:

```ts
app.post('/admin/users/:id/impersonate', async (c) => {
  const admin = await auth.userOf(c);
  if (admin?.role !== 'admin') return c.json({ error: 'forbidden' }, 403);
  const made = await auth.impersonate(c, admin, c.req.param('id'), { minutes: 30 });
  return made ? c.json(made) : c.json({ error: 'not_found' }, 404);
});
```

It gives `{ token, user, expiresAt }`, or `null` when the user is unknown or banned. The default is 60 minutes. The
token is a bearer token: the admin's page uses it in place of its own, and goes back to its own to stop. It is not
handed to the session transport, so with cookie sessions the admin's own cookie stays as it is.

Such a session is marked:

- `GET /auth/me` has `impersonatedBy`, the admin's id, so the page can show a banner.
- `auth.sessionOf(c).impersonatedBy` says the same to your own routes.
- It cannot be renewed, so it ends when it was set to.
- It cannot change how the account is signed in to, or what it has. Changing the password or the email, setting up,
  enabling or disabling two-factor, passkeys, linking or unlinking a provider, making or removing API keys, ending
  the user's other sessions and deleting the account all answer `403 impersonating`, even with the right password.
  It can end itself. Making new backup codes is not refused this way; it asks for a code of the user's two-factor,
  which the admin does not have.
- The event `auth.impersonate` is written, with the admin as the actor and the user as the subject.

The user sees it in their [list of sessions](sessions.md#the-sessions-of-an-account), with `impersonatedBy` set.

## Removing an account

`auth.removeAccount(userId)` deletes the account and everything of it the library keeps: its sessions, passkeys,
linked providers, API keys, invites for a reset and pending links, and the sessions it began as other users. `false`
when there is none. Called inside a transaction of yours, it is part of that transaction, so you can delete your own
rows with it. It is what
[`POST /account/delete`](accounts.md#deleting-the-account) runs for the user themselves.
