import { readFileSync } from 'node:fs';
import { expect, it } from 'vitest';
import * as main from '../src/index.ts';
import * as hono from '../src/hono.ts';

const read = (path: string) => readFileSync(new URL(path, import.meta.url), 'utf8').replace(/\r\n/g, '\n');

// the first code block of Getting started is the example that runs here, so the docs can't drift from the code
it('has the quick-start example as the first code block of Getting started', async () => {
	const guide = read('../docs/guide/getting-started.md');
	const block = /```ts\n([\s\S]*?)```/.exec(guide)?.[1];
	expect(block?.trim()).toBe(read('../examples/quick-start.ts').trim());

	process.env.DB_PATH = ':memory:';
	const { default: app } = await import('../examples/quick-start.ts');
	expect((await app.request('/private')).status).toBe(401);
	const setup = await app.request('/auth/setup', {
		method: 'POST',
		headers: { 'content-type': 'application/json' },
		body: JSON.stringify({ email: 'ana@example.com', password: 'correct horse' }),
	});
	expect(setup.status).toBe(201);
	const { token } = (await setup.json()) as { token: string };
	const hello = await app.request('/private', { headers: { authorization: `Bearer ${token}` } });
	expect(await hello.json()).toEqual({ hello: 'ana@example.com' });
});

// every value the package exports is named in the API page
it('names every export in the API page', () => {
	const api = read('../docs/guide/api.md');
	const missing = [...Object.keys(main), ...Object.keys(hono)].filter((name) => !api.includes(`\`${name}`));
	expect(missing).toEqual([]);
});

// a link to another guide must point at a file, and a link with an anchor at a heading that exists
it('links only to guides and headings that exist', () => {
	const pages = ['index', ...['getting-started', 'database', 'sessions', 'two-factor', 'invites-and-links', 'passkeys', 'providers', 'hooks', 'recipes', 'api', 'security', 'accounts', 'api-keys', 'admin', 'client', 'comparison'].map((name) => `guide/${name}`)];
	const slug = (heading: string) =>
		heading
			.replace(/`/g, '')
			.toLowerCase()
			.replace(/[^a-z0-9 _-]/g, '')
			.replace(/ /g, '-');
	const anchors = new Map(pages.map((page) => [page, new Set([...read(`../docs/${page}.md`).matchAll(/^#{1,6} (.+)$/gm)].map((m) => slug(m[1]))) ]));
	const broken: string[] = [];
	for (const page of pages) {
		const dir = page.includes('/') ? 'guide/' : '';
		for (const [, target] of read(`../docs/${page}.md`).matchAll(/\]\((?!https?:)([^)\s]+\.md(?:#[^)\s]*)?)\)/g)) {
			const [file, anchor] = target.split('#');
			const resolved = file.startsWith('guide/') ? file : `${dir}${file}`.replace(/^guide\/\.\.\//, '');
			const key = resolved.replace(/\.md$/, '');
			if (!anchors.has(key)) broken.push(`${page}: ${target}`);
			else if (anchor && !anchors.get(key)!.has(anchor)) broken.push(`${page}: ${target}`);
		}
	}
	expect(broken).toEqual([]);
});
