# brace-auth and better-auth

[better-auth](https://www.better-auth.com) is the best known sign-in library for TypeScript, and it does much more
than brace-auth. This page says where the two differ, so you can tell which one fits your project.

It compares brace-auth 0.6.0 with better-auth 1.7.32, as its documentation and its npm package were on 25 December
2026. better-auth changes quickly, so check [its documentation](https://www.better-auth.com/docs) before you decide
on a detail. Nothing here was measured: there are no benchmarks on this page.

## In short

- **brace-auth** is a small library for one kind of app: a Hono server with a SQL database, where the app keeps its
  own roles, permissions and mail. It gives you accounts, sessions and the checks around them, as routes and as
  functions.
- **better-auth** calls itself a framework for authentication and authorization. It works with most TypeScript
  frameworks and databases, has client libraries for the common UI frameworks, and adds features through a large set
  of plugins: organizations, roles, single sign-on, payments and more.

If you are not on Hono, or you need something from the plugin list below, the choice is already made: use
better-auth.

## Scope

brace-auth says who someone is. What they may do is the app's business: a role is a column of your own that
[`newAccount`](hooks.md#newaccounthow) fills in, and the library never reads it. There is no permission system, no
organization or team, and no user interface.

better-auth covers authorization as well. Its admin plugin adds a `role` to users with its own permissions, and its
organization plugin adds organizations, members, invitations, roles and teams. Other plugins make your app an OAuth
or OpenID Connect provider, add single sign-on with SAML, or connect a payment service.

## Frameworks and runtimes

| | brace-auth | better-auth |
| --- | --- | --- |
| Server | Hono 4.12 or 5. The routers are Hono routers; the parts in `brace-auth` (passwords, tokens, two-factor, invites, API keys) need no Hono, but there are no routes for another framework. | Any framework that can pass on a standard `Request`. Its documentation has pages for Hono, Express, Fastify, Elysia, NestJS, Nitro, Next.js, Nuxt, SvelteKit, Astro, React Router, SolidStart, TanStack Start and others. |
| Runtime | Node 20 or later. It uses `node:crypto` and `node:async_hooks`. Other runtimes are not tested. | Its documentation has a guide for Cloudflare Workers and install commands for Bun. A list of supported runtimes was not found there. |
| Client | One typed client built on `fetch` ([`brace-auth/client`](client.md)), and an OpenAPI description of the routes. No components and no bindings for a UI framework. | Clients for React, Vue, Svelte and Solid besides plain JavaScript, and packages for Expo and Electron. |
| Module format | ESM only | Not checked |

## Databases

| | brace-auth | better-auth |
| --- | --- | --- |
| Databases | SQLite, Postgres, MySQL | SQLite, Postgres, MySQL and MS SQL built in; MongoDB by an adapter; more through community adapters |
| How it connects | A `node:sqlite` or better-sqlite3 connection as it is, or any Drizzle database through `fromDrizzle`. The statements are the library's own SQL; Drizzle only carries them. | Kysely is built in. There are adapters for Drizzle, Prisma and MongoDB. |
| Making the tables | `await createTables(db)`, or the tables as a Drizzle schema for drizzle-kit | A command line tool: `npx auth@latest migrate` with Kysely, or `generate` to write a Drizzle or Prisma schema |
| Without a database | No | Yes: sessions can be kept in cookies alone |
| Another store | The limits can be kept anywhere through a function of your own, such as Redis | Sessions and limits can be kept in a second store; there is a package for Redis |
| Your own columns | [`columns`](hooks.md#columns), filled by `newAccount` | `additionalFields` on users and sessions |

See [Database](database.md) for how brace-auth uses each database.

## Features side by side

"Plugin" means a plugin inside the `better-auth` package; "package" means a separate `@better-auth/…` package.

| | brace-auth | better-auth |
| --- | --- | --- |
| Email and password | Yes, hashed with scrypt | Yes, hashed with scrypt, or your own function |
| Sign-up with email verification | Yes, off until you turn it on. The account is made when the link is opened, so there are no unverified accounts. | Yes. Users have an `emailVerified` field. |
| The first account | `POST /setup` makes it, once | Not found in its documentation; the command line tool has `create-admin` |
| Password reset by email | Yes | Yes |
| Magic links | Yes | Plugin |
| Sign-in codes by email | Yes | Plugin |
| Two-factor with an authenticator app | Yes, with a QR code and ten backup codes | Plugin, with backup codes |
| Two-factor codes by email or SMS, trusted devices | No | Plugin |
| Passkeys | Yes, as a second factor or on their own | Package |
| Sign-in with providers | Google, Microsoft, GitHub, Apple and any OpenID Connect provider | Pages for 36 providers, and a plugin for any OAuth provider |
| Invites | Yes, with data of the app's own, such as a role | In the organization plugin |
| Change password, change email, delete the account | Yes | Yes |
| List and end sessions | Yes | Yes |
| API keys | Yes | Package |
| Ban a user, sign in as a user | Functions the app calls behind its own check | Admin plugin, with routes and its own roles |
| Check passwords against known breaches | Yes, `breachedPassword()` | Plugin |
| OpenAPI description | Yes | Plugin |
| Roles and permissions | No: the app's | Admin and organization plugins |
| Organizations and teams | No | Plugin |
| Usernames, phone numbers, anonymous users | No | Plugins |
| Single sign-on (SAML), SCIM | No | Packages |
| Being an OAuth or OpenID Connect provider, JWTs | No | Plugins and packages |
| Several accounts signed in at once | No | Plugin |
| Captcha | No; a honeypot field and limits | Plugin |
| Payments (Stripe and others) | No | Plugins and packages |
| Two kinds of account in one database | Yes: [realms](database.md#realms) | Not found in its documentation |

## Sessions and limits

Both keep sessions in the database and can carry them in a cookie.

- **How the session travels.** brace-auth returns a bearer token by default, for a server that calls the API itself,
  and has [`cookieSession()`](sessions.md#cookie-sessions) for a browser that calls it directly. better-auth uses
  cookies by default and has a bearer plugin.
- **What is stored.** brace-auth stores only the SHA-256 hash of a session token, so a session cannot be taken from a
  copy of the database. How better-auth stores session tokens was not found in its documentation.
- **How long.** A brace-auth session lasts 30 days unless you say otherwise; a better-auth session 7 days.
- **Requests from other sites.** Both check where a cookie request comes from.
- **Limits.** brace-auth counts failures: five wrong passwords or codes for one email lock it for up to 15 minutes, and
  each public form has its own limit per email and per address; see [Security](security.md#what-is-limited).
  better-auth limits requests per address: 100 in 10 seconds by default, and stricter where you set a rule for a route; off in
  development. It locks an account after repeated wrong two-factor codes; a lock after wrong passwords was not found
  in its documentation.

## Setting up and extending

**brace-auth** has no command line tool and no configuration file. You call `createAuth(db, options)` and mount its
router where you want it. An app extends it in two ways:

- [Hooks](hooks.md): functions you pass, such as `newAccount`, `onEvent`, `links.send` and `checkPassword`.
- The parts on their own: `createTokens`, `createInvites`, `createTwoFactor` and `createApiKeys` work without the
  router, and `auth.signIn` ends a sign-in that your own code vouched for.

There are no plugins. What the library does not do, you write in your app, or it is added to the library.

**better-auth** is set up in an `auth.ts` file that its command line tool reads to make the tables. You mount one
handler, for Hono with `app.on(['POST', 'GET'], '/api/auth/*', (c) => auth.handler(c.req.raw))`, and call it from the
client library. It is extended through plugins, which can add routes, tables and columns, and client methods, and
through hooks before and after its routes and its database writes. You can write plugins of your own, and there are
community plugins.

Both leave sending email to the app.

## Dependencies and size

These are the published packages, as npm lists them. They say nothing about the size of a bundle.

| | brace-auth 0.6.0 | better-auth 1.7.32 |
| --- | --- | --- |
| Dependencies | 1: valibot | 17, among them zod, kysely, jose and eight `@better-auth/…` packages |
| Peer dependencies | hono; optional: drizzle-orm, `@simplewebauthn/server`, oauth4webapi | 19, for the framework, database or tool you use |
| Unpacked size, without dependencies | 0.7 MB in 30 files | 2.1 MB in 473 files |

brace-auth's source is about 4,300 lines of TypeScript, short enough to read before you rely on it.

## Maturity

Here better-auth is far ahead.

| | brace-auth | better-auth |
| --- | --- | --- |
| On npm since | December 2026 | April 2024 |
| Version | 0.6.0. Before 1.0 a minor version may break things: 0.5 made every database call asynchronous and 0.6 renamed a table. | 1.7.32 |
| Who uses it | [brace-cms](https://github.com/pavlovt/brace-cms), which it was taken out of | About 31,000 stars on GitHub |
| Who writes it | One maintainer | About a thousand contributors on GitHub |
| Security review | The project's own; no outside audit | Not checked |
| Help | The guides, and issues on GitHub | Large documentation, a community, community plugins, and a paid service with a dashboard and managed email |
| Licence | MIT | MIT |

A larger project has had more people look for its mistakes, and more people to ask. A smaller one has less code to
go wrong and less to learn.

## Choose brace-auth when

- Your server is Hono on Node, with SQLite, Postgres or MySQL.
- You want sign-in only, and your app already has, or wants, its own roles and permissions.
- You want few dependencies and code you can read in an afternoon.
- A server of yours calls the API, as an admin panel does, and bearer tokens suit you.
- You need accounts made by invite, a first account made at setup, or two kinds of account side by side, as a CMS
  with admins and visitors has.
- You accept a young library with one maintainer, and breaking changes before 1.0.

## Choose better-auth when

- You are not on Hono: Next.js, SvelteKit, Nuxt, Express and the others are its ground.
- You run on Cloudflare Workers: better-auth has a guide for it, and brace-auth is not tested there.
- You use Prisma, MongoDB or MS SQL, or you want sessions without a database.
- You need organizations, teams, roles and permissions ready made.
- You need single sign-on with SAML, SCIM, to be an OAuth provider yourself, phone numbers, usernames, anonymous
  users or payments.
- You want client hooks for React, Vue, Svelte or Solid, or an app for Expo.
- You want a library that many people use, with a paid service behind it and a plugin for most things.
