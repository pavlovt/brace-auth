// llms.txt and llms-full.txt: the documentation for a coding assistant.
//
//   node scripts/llms.mjs              writes docs/llms.txt
//   node scripts/llms.mjs --check      fails if docs/llms.txt is not what would be written
//   node scripts/llms.mjs --site _site adds to a built site: each page as .md, llms.txt and llms-full.txt
//
// The pages and their order are the sidebar of docs/_layouts/default.html. docs/llms.txt is committed; a
// test runs the check. llms-full.txt is every page in one file: the site build writes it, it is not committed.
import { mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const repo = fileURLToPath(new URL('../', import.meta.url));
const read = (file) => readFileSync(join(repo, file), 'utf8').replaceAll('\r\n', '\n');

const SITE = 'https://pavlovt.github.io/brace-auth/';
const NAME = 'brace-auth';

const frontMatter = /^---\n(.*?\n)??---\n+/s;
const markdownOf = (file) => read(`docs/${file}`).replace(frontMatter, '');

// Markdown as one line of plain text.
const plain = (markdown) =>
  markdown
    .replace(/!\[[^\]]*\]\([^)]*\)/g, '')
    .replace(/\[([^\]]*)\]\([^)]*\)/g, '$1')
    .replace(/\*\*|`/g, '')
    .replace(/\s+/g, ' ')
    .trim();

/** The first block of a page that is prose: not a heading, image, list, quote, table or code. */
const firstParagraph = (markdown) =>
  plain(markdown.split(/\n\s*\n/).find((block) => !/^\s*(#|>|\||<|```|[-*+] |\d+\. |!\[)/.test(block) && block.trim()) ?? '');

const description = (file) => {
  const given = frontMatter.exec(read(`docs/${file}`))?.[1]?.match(/^description:\s*(.+)$/m)?.[1];
  if (given) return given.replace(/^(["'])(.*)\1$/, '$2');
  return firstParagraph(markdownOf(file)).split(/(?<=[.!?])\s+(?=[A-Z])/)[0].replace(/:$/, '.');
};

/** The sidebar of the layout: the order of everything that is made from the docs. */
export function sections() {
  const layout = read('docs/_layouts/default.html');
  const nav = /<nav class="docs-side"[^>]*>(.*?)<\/nav>/s.exec(layout)?.[1];
  if (!nav) throw new Error('docs/_layouts/default.html: no <nav class="docs-side">');
  const found = [];
  for (const [, section, path, title] of nav.matchAll(
    /<p>(.*?)<\/p>|<a href="\{\{ site\.baseurl \}\}\/([^"]*)"[^>]*>(.*?)<\/a>/g,
  )) {
    if (section) found.push({ title: section, pages: [] });
    else {
      const name = path.replace(/\/$/, '') || 'index';
      found.at(-1).pages.push({ title, file: `${name}.md`, url: `${SITE}${name}.md` });
    }
  }
  return found;
}

const head = () => `# ${NAME}\n\n> ${firstParagraph(markdownOf('index.md'))}\n\n`;

export function llmsTxt() {
  const list = ({ title, pages }) =>
    `## ${title}\n\n${pages.map((page) => `- [${page.title}](${page.url}): ${description(page.file)}`).join('\n')}\n`;
  return head() + sections().map(list).join('\n');
}

// In the long file a link to another page is absolute, so that a page makes sense on its own: with an
// anchor to the page of the site, without one to the file itself. Code is left as it is.
const absolute = (markdown, url) =>
  markdown
    .split(/(^```[\s\S]*?^```)/m)
    .map((part, i) =>
      i % 2
        ? part
        : part.replace(/\]\((?![a-z]+:)([^)\s]+)\)/g, (_, link) => {
            const target = new URL(link, url);
            if (target.hash) target.pathname = target.pathname.replace(/(\/index)?\.md$/, '/');
            return `](${target})`;
          }),
    )
    .join('');

export function llmsFullTxt() {
  const whole = ({ title, file, url }) => {
    const markdown = absolute(markdownOf(file), url);
    const titled = markdown.startsWith('# ') ? markdown : `# ${title}\n\n${markdown}`;
    return `---\n\n${titled.replace(/^(# .+)\n/, `$1\n\nURL: ${url}\n`)}`;
  };
  return head() + sections().flatMap((section) => section.pages).map(whole).join('\n');
}

function addTo(site) {
  const write = (file, text) => {
    mkdirSync(dirname(join(site, file)), { recursive: true });
    writeFileSync(join(site, file), text);
  };
  for (const { file } of sections().flatMap((section) => section.pages)) write(file, markdownOf(file));
  write('llms.txt', llmsTxt());
  write('llms-full.txt', llmsFullTxt());
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const [option, folder] = process.argv.slice(2);
  if (option === '--check') {
    if (read('docs/llms.txt') !== llmsTxt()) {
      console.error('docs/llms.txt is not what would be written. Run `node scripts/llms.mjs`.');
      process.exit(1);
    }
  } else if (option === '--site' && folder) addTo(resolve(folder));
  else if (option === undefined) writeFileSync(join(repo, 'docs/llms.txt'), llmsTxt());
  else {
    console.error('usage: node scripts/llms.mjs [--check | --site <folder>]');
    process.exit(2);
  }
}
