# API keys

A key lets a program call your app in a user's name, without a login: a script, a CI job, another service. A key looks
like `bk_` and 43 random characters. It is shown once, when it is made, and only its SHA-256 hash is stored in
`auth_api_keys`.

## Checking a key

`auth.userForApiKey(key)` gives `{ user, key }`, or `undefined` when the key is unknown, has expired, or its user is
[banned](admin.md#banning). It works whether or not the routes below are on. Which header carries the key is yours to
choose:

```ts
app.use('/api/*', async (c, next) => {
  const found = await auth.userForApiKey(c.req.header('x-api-key')) ?? undefined;
  const user = found?.user ?? await auth.userOf(c);
  if (!user) return c.json({ error: 'unauthorized' }, 401);
  c.set('user', user);
  c.set('apiKey', found?.key);
  await next();
});
```

A key is not a session: the library's own routes do not take one, so a key cannot change the password, make another
key or delete the account.

When a key is used is noted in `lastUsedAt`, at most once a minute.

A [password reset](invites-and-links.md#password-reset) removes the account's keys, as it removes its passkeys: it
is a recovery, and a key made by whoever had the account must not outlive it. Changing the password while signed in
keeps them.

## Letting users make their own

```ts
createAuth(db, { /* … */ apiKeys: true });
```

| Route | Needs | Answers |
| --- | --- | --- |
| `GET /auth/api-keys` | session | The user's keys: `id`, `name`, `hint`, `data`, `createdAt`, `lastUsedAt`, `expiresAt` |
| `POST /auth/api-keys` | session, password (an account without one: a session under 10 minutes old, else `403 sign_in_again`) | `201` with the same and `key`, the key itself |
| `DELETE /auth/api-keys/:id` | session | `204`, or `404 not_found` |

`POST` takes `{ "name": "ci", "password": "…", "days": 90 }`. `name` is 1 to 60 characters. `days` is optional, a
whole number from 1 to 3650; without it the key does not expire. `hint` is the first characters of the key, such as `bk_3fQx`, so someone can tell their keys apart.

## Making them yourself

`auth.apiKeys` is the store, for keys your own code makes, such as ones with a scope. Each of its members returns a
promise:

```ts
const { key, record } = await auth.apiKeys.issue(user.id, 'reports', { days: 30, data: { scopes: ['read'] } });
```

| Member | Does |
| --- | --- |
| `issue(userId, name, { days, data })` | A new key; `key` is returned this once |
| `verify(key)` | The key's record, or `undefined`; it does not look at the user |
| `list(userId)` | The user's keys |
| `revoke(id, userId?)` | Takes a key back; with `userId`, only when it is that user's |
| `revokeAll(userId)` | Takes back every key of a user |

`data` is opaque to the library, like the `data` of an invite. What a key may do is your app's to decide: read
`found.key.data` where you check the key. Keys made through the route have an empty `data`, `{}`.

`createApiKeys(db)` from `brace-auth` is the same store without `createAuth`.
