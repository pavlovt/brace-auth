# Sessions

A login gives back a random token. This page explains what that token is, how it ends, and how your own routes use
it.

## The token

`POST /auth/login`, `POST /auth/setup`, an accepted invite, a magic link and a provider sign-in all end the same way:
`{ "token": "…", "user": { … } }`, after the [code step](two-factor.md#logging-in) when the user has two-factor on.
The token is 43 random characters. Only its SHA-256 hash is stored in `sessions`, so
the database does not hold anything that can be sent as a token.

The client sends it with every request:

```
Authorization: Bearer <token>
```

A session lasts 30 days unless you set another time, below. Expired rows are removed whenever a new session starts.

## How long a session lasts

```ts
createAuth(db, { /* … */ sessions: { days: 14, renew: true } });
```

| Option | Default | |
| --- | --- | --- |
| `days` | 30 | How long a session lasts from when it starts |
| `renew` | `false` | Whether using a session starts that time again, so only an unused one runs out |

With `renew`, someone who comes back within `days` stays signed in for as long as they keep coming back. Without it a
session ends `days` after the login, however much it is used. With [cookie sessions](#cookie-sessions), give the
cookie the same `days`; a renewed session sends the cookie again, so the browser keeps it as long.

## The sessions of an account

Each session has an id, when it started, when it was last used, and the browser and address it started from. The
address is there when you pass [`addressOf`](hooks.md#addressofc).

| Route | Answers |
| --- | --- |
| `GET /auth/sessions` | The open sessions of the user, newest first; `current: true` marks the one that asked |
| `DELETE /auth/sessions/:id` | `204`; ends one, which may be the current one |
| `DELETE /auth/sessions` | `204`; ends every session but the current one |

```json
{ "id": "…", "createdAt": "…", "lastUsedAt": "…", "expiresAt": "…", "userAgent": "Mozilla/5.0 …", "address": "203.0.113.7", "impersonatedBy": null, "current": true }
```

`lastUsedAt` is written at most once a minute. `auth.sessionOf(c)` gives the session of a request to your own routes,
and [Admin](admin.md#sessions-of-a-user) has the same list for any user.

## Logging out

`POST /auth/logout` with the token deletes that session and answers `204`. Other sessions of the same user are not
touched. Changing a password through an invite or a reset link ends all of the user's sessions, and
[changing it while signed in](accounts.md#changing-the-password) ends all the others.

## Protecting your own routes

`auth.userForToken(token)` gives the user a token belongs to, or `undefined` when it is unknown or has expired. The
user has the `id` and `email` and any [`columns`](database.md#your-own-columns) you named.

```ts
import { bearer } from 'brace-auth';

app.use('/api/*', async (c, next) => {
  const user = await auth.userForToken(bearer(c.req.header('authorization')) ?? '');
  if (!user) return c.json({ error: 'unauthorized' }, 401);
  c.set('user', user);
  await next();
});
```

`bearer` reads the token out of the header and returns `undefined` for anything that is not `Bearer <token>`.

## Cookie sessions

A bearer token suits an app whose own server calls the API, as brace-cms's admin does: the token never reaches the
browser's JavaScript. A browser app that calls the API itself wants the token where a script cannot read it, and it
needs it sent with requests that cannot carry a header, such as an `EventSource` or an `<img>`. That is a cookie:

```ts
import { cookieSession, createAuth } from 'brace-auth/hono';

const auth = createAuth(db, { issuer: 'My App', me: () => ({}), newAccount: () => ({}), session: cookieSession() });
```

Every way of signing in then answers `{ user: { … } }` without a token, and sets an `HttpOnly` cookie.
`POST /auth/logout` removes it.

| Option | Default | |
| --- | --- | --- |
| `name` | `session` | The cookie's name |
| `path` | `/` | The paths the browser sends it to |
| `days` | 30 | How long the browser keeps it; give it the `days` of [`sessions`](#how-long-a-session-lasts) |
| `sameSite` | `Lax` | `Strict` also keeps it off the first request of a visit that began on another site |
| `secure` | by the request | HTTPS only. By default when the request came over HTTPS, as its URL or `X-Forwarded-Proto` says |
| `origins` | none | Other origins whose pages may call the routes, for an API on another host than the app |
| `header` | `true` | Also take a bearer token, for clients that are not browsers |

### Requests that another site started

A browser sends a cookie with requests that other sites start, so with cookies every request that changes something
is checked: every method but `GET`, `HEAD` and `OPTIONS` is answered `403 { error: cross_site }` unless the request
comes from the app's own pages. The library's routers do this themselves; only the address Apple posts its answer
to is left out. **Your own routes must ask too**, before they act:

```ts
app.use('/api/*', async (c, next) => {
  if (auth.session.refuses?.(c)) return c.json({ error: 'cross_site' }, 403);
  const user = await auth.userOf(c);
  if (!user) return c.json({ error: 'unauthorized' }, 401);
  c.set('user', user);
  await next();
});
```

`auth.userOf(c)` reads the token wherever the session keeps it, and `auth.tokenOf(c)` gives the token itself.

How a request is judged:

- `GET`, `HEAD` and `OPTIONS` are never refused, so they must not change anything.
- A request with a bearer token is not refused: a browser adds no such header by itself, and with it the cookie is
  not read.
- An `Origin` you listed in `origins` passes.
- Otherwise the browser's own `Sec-Fetch-Site` decides: only `same-origin`, and `none` for an address the person
  typed, pass.
- A browser too old to send it is judged by `Origin`, which must name the host the request was sent to.
- A request with neither header is not from a browser and passes.

Behind a proxy that changes the `Host` header, list the public origin in `origins`.

### Your own transport

`session` takes any object with `read(c)`, `start(c, token)`, `end(c)` and, when it needs them, `refuses(c)` and
`renew(c, token)`, which is told when a session was renewed:
the type is `SessionTransport`. `bearerSession` is the default. Give the same one to `createPasskeys` as
`session: auth.session`; `createOAuth` takes it from `auth`.

## Requiring two-factor setup

When you [require two-factor login](two-factor.md#requiring-it), `await auth.mustSetUpTwoFactor(userId)` says whether
a user still has to set it up. The library does not block anything itself: your own routes decide what such a user may
reach, and should leave the `/auth/two-factor` routes open to them.
