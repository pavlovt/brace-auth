# Security policy

## Reporting a vulnerability

Please report a security problem in private, not in a public issue, discussion or pull request.

Open the [Security tab](https://github.com/pavlovt/brace-auth/security) of this repository and choose
**Report a vulnerability**. The report is visible only to you and the maintainer.

A report is easiest to act on when it says:

- the version (or the commit) it was found in;
- who can do it: a visitor without an account, a signed-in user, or someone who holds a token, link or code;
- the steps or a small script that shows it, on a setup of your own;
- what it leads to, and what you did not check.

Test only on your own installation, never on someone else's site or data.

## What to expect

- An answer within a few days that says whether the report is confirmed.
- A fix, and a note of it that starts with "Security:".
- Credit if you want it, under the name you give.
- A CVE through a GitHub security advisory where the problem calls for one.

Please keep the report private until the fix is out.

## Supported versions

Fixes go into the latest release of `brace-auth` on npm. Older versions are not patched: the fix is to update.

## Scope

In scope: the code of this repository as published in `brace-auth`: passwords, sign-up, sessions, two-factor,
invites, password reset, magic links and sign-in codes, changing and deleting an account, passkeys, the sign-in
providers, API keys, the functions for admins, the client, and the storage on SQLite, Postgres and MySQL.

Out of scope: the application that mounts it (its own routes, its cookie and proxy settings, the secrets it
keeps), the examples when run as they are on the open internet, and problems in a dependency that can't be
reached through brace-auth: report those to the dependency.
