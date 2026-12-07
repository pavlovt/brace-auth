# Sessions

A login gives back a random token. This page explains what that token is, how it ends, and how your own routes use
it.

## The token

`POST /auth/login`, `POST /auth/setup`, an accepted invite, a magic link and a provider sign-in all end the same way:
`{ "token": "…", "user": { … } }`. The token is 43 random characters. Only its SHA-256 hash is stored in `sessions`, so
the database does not hold anything that can be sent as a token.

The client sends it with every request:

```
Authorization: Bearer <token>
```

A session lasts 30 days. Expired rows are removed whenever a new session starts.

## Logging out

`POST /auth/logout` with the token deletes that session and answers `204`. Other sessions of the same user are not
touched. Changing a password through an invite or a reset link ends all of the user's sessions.

## Protecting your own routes

`auth.userForToken(token)` gives the user a token belongs to, or `undefined` when it is unknown or has expired. The
user has the `id` and `email` and any [`columns`](database.md#your-own-columns) you named.

```ts
import { bearer } from 'brace-auth';

app.use('/api/*', async (c, next) => {
  const user = auth.userForToken(bearer(c.req.header('authorization')) ?? '');
  if (!user) return c.json({ error: 'unauthorized' }, 401);
  c.set('user', user);
  await next();
});
```

`bearer` reads the token out of the header and returns `undefined` for anything that is not `Bearer <token>`.

## Why bearer tokens only

brace-cms's admin calls the API from its own server, so the token never reaches a browser's JavaScript and no cookie,
and so no CSRF defence, is involved. A browser app that calls the API directly would want an `HttpOnly` cookie and
CSRF protection instead. That is on the [roadmap](https://github.com/pavlovt/brace-auth/blob/main/ROADMAP.md) and not
in 0.1.0. Until then, keep the token out of `localStorage` if the page runs third-party scripts; see
[Security](security.md#on-the-client).

## Requiring two-factor setup

When you [require two-factor login](two-factor.md#requiring-it), `auth.mustSetUpTwoFactor(userId)` says whether a
user still has to set it up. The library does not block anything itself: your own routes decide what such a user may
reach, and should leave the `/auth/two-factor` routes open to them.
