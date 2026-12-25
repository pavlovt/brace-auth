import type { Context } from 'hono';
import { deleteCookie, getCookie, setCookie } from 'hono/cookie';
import { bearer } from './crypto.ts';

/**
 * How a session's token travels between the client and the routes: where a request carries it, and what happens when
 * a session starts or ends. The routers ask it and never read a header or a cookie themselves.
 */
export type SessionTransport = {
	/** The session token a request carries, or undefined. */
	read(c: Context): string | undefined;
	/** Told the token of a session that has just started. What it returns is the `token` of the answer; undefined leaves it out. */
	start(c: Context, token: string): string | undefined;
	/** Told that the session of the request has ended. */
	end(c: Context): void;
	/** Told that the session of the request was renewed, so what the client keeps can last as long. */
	renew?(c: Context, token: string): void;
	/** Whether the request must be refused before its route runs, as one that another site started. Answered with `403 cross_site`. */
	refuses?(c: Context): boolean;
};

/** The default: the token is given in the answer, and comes back in an `Authorization: Bearer` header. */
export const bearerSession: SessionTransport = {
	read: (c) => bearer(c.req.header('authorization')),
	start: (_c, token) => token,
	end: () => {},
};

export type CookieSessionOptions = {
	/** The cookie's name. Default `session`. */
	name?: string;
	/** The paths the browser sends it to. Default `/`. */
	path?: string;
	/** Days the browser keeps it; a session itself lasts 30. Default 30. */
	days?: number;
	/** Default `Lax`. `Strict` also keeps it off the first request of a visit that started on another site. */
	sameSite?: 'Lax' | 'Strict';
	/** Whether the cookie is for HTTPS only. Default: when the request came over HTTPS, as its URL or `X-Forwarded-Proto` says. */
	secure?: boolean;
	/** Other origins whose pages may call the routes, such as `https://admin.example.com` for an API on another host. */
	origins?: readonly string[];
	/** Also take a token from an `Authorization: Bearer` header, for clients that are not browsers. Default true. */
	header?: boolean;
};

const safeMethods = new Set(['GET', 'HEAD', 'OPTIONS']);

const hostOf = (origin: string) => {
	try {
		return new URL(origin).host;
	} catch {
		return undefined;
	}
};

/**
 * Sessions in an `HttpOnly` cookie, for a browser app that calls the routes itself. The token is never in an answer,
 * so a script on the page cannot read it. A browser sends a cookie with requests that other sites start, so a request
 * that changes something is refused unless it comes from the app's own pages: `refuses` is that check, and the app
 * runs it in front of its own routes too.
 */
export function cookieSession({ name = 'session', path = '/', days = 30, sameSite = 'Lax', secure, origins = [], header = true }: CookieSessionOptions = {}): SessionTransport {
	const allowed = new Set(origins);
	const overHttps = (c: Context) => secure ?? (new URL(c.req.url).protocol === 'https:' || c.req.header('x-forwarded-proto') === 'https');
	const fromHeader = (c: Context) => (header ? bearer(c.req.header('authorization')) : undefined);
	return {
		read: (c) => fromHeader(c) ?? getCookie(c, name),
		start(c, token) {
			setCookie(c, name, token, { path, httpOnly: true, sameSite, secure: overHttps(c), maxAge: days * 86_400 });
			return undefined;
		},
		end(c) {
			deleteCookie(c, name, { path, secure: overHttps(c) });
		},
		renew(c, token) {
			// only the cookie that carried it: a client that sent a header keeps its own token
			if (getCookie(c, name) === token) setCookie(c, name, token, { path, httpOnly: true, sameSite, secure: overHttps(c), maxAge: days * 86_400 });
		},
		refuses(c) {
			if (safeMethods.has(c.req.method)) return false;
			// a browser never adds this header by itself, and with it the cookie is not read
			if (fromHeader(c)) return false;
			const origin = c.req.header('origin');
			if (origin && allowed.has(origin)) return false;
			// what the browser itself says about where the request began; a page cannot set it
			const site = c.req.header('sec-fetch-site');
			if (site) return site !== 'same-origin' && site !== 'none';
			// neither header: not a browser, so no cookie was sent behind anyone's back
			if (!origin) return false;
			return hostOf(origin) !== c.req.header('host');
		},
	};
}
