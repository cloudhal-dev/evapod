// Makes the pages of the site from the documents of this repository. They stay the only source: whoever changes one,
// or adds one, changes the site.
import { execFileSync } from 'node:child_process';
import { existsSync, mkdirSync, readFileSync, readdirSync, rmSync, writeFileSync } from 'node:fs';
import { dirname, join, normalize } from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = fileURLToPath(new URL('..', import.meta.url));
const OUT = fileURLToPath(new URL('src/content/docs/', import.meta.url));
const GENERATED = fileURLToPath(new URL('src/generated/', import.meta.url));
const GITHUB = 'https://github.com/cloudhal-dev/evapod';

// Of the README, for whoever works on evapod itself. Every other section becomes a page.
const NOT_A_PAGE = ['Build and test', 'Taking part', 'Licence'];
const PROJECT = ['docs/roadmap.md', 'docs/releasing.md', 'CHANGELOG.md', 'CONTRIBUTING.md', 'SECURITY.md', 'CODE_OF_CONDUCT.md'];

/// As GitHub and Astro name a heading.
export const slug = (text) =>
  text.toLowerCase().replace(/[^\p{L}\p{N}\s_-]/gu, '').replace(/\s/g, '-');

/// Calls `change` for the lines that are not in a block of code.
function outsideOfCode(text, change) {
  let fence = null;
  return text
    .split('\n')
    .map((line) => {
      const mark = line.match(/^\s*(```+|~~~+)/)?.[1];
      if (mark && (!fence || mark.startsWith(fence))) {
        fence = fence ? null : mark;
        return line;
      }
      return fence ? line : change(line);
    })
    .join('\n');
}

/// The part before the first `## `, and one part for each of them.
export function sections(text) {
  const parts = [{ title: null, lines: [], headings: [] }];
  outsideOfCode(text, (line) => {
    const title = line.match(/^## (.+)/)?.[1];
    if (title) parts.push({ title, headings: [] });
    const heading = line.match(/^###+ (.+)/)?.[1];
    if (heading) parts.at(-1).headings.push(slug(heading));
    return line;
  });
  const cuts = parts.slice(1).map((part) => text.indexOf(`\n## ${part.title}\n`));
  return parts.map(({ title, headings }, i) => {
    const from = i === 0 ? 0 : cuts[i - 1] + `\n## ${title}\n`.length;
    const body = text.slice(from, cuts[i] ?? text.length).trim();
    // The title of the page takes the place of the heading above them.
    const higher = title ? outsideOfCode(body, (line) => line.replace(/^#(##+ )/, '$1')) : body;
    return { title, headings, body: higher };
  });
}

function folderOf(file) {
  if (file.startsWith('docs/rfcs/')) return 'rfcs';
  if (file.startsWith('docs/adr/')) return 'adr';
  if (PROJECT.includes(file)) return 'project';
  // A measurement or a review says when it was made.
  return /-\d{4}-\d{2}\.md$/.test(file) ? 'evidence' : 'guides';
}

/// Where a link in `source` leads on the site. What has no page there is shown on GitHub.
export function link(target, source, pages, exists) {
  const own = target.startsWith(`${GITHUB}/blob/main/`);
  if (!own && /^([a-z][a-z0-9+.-]*:|\/\/)/i.test(target)) return target;
  const [path, anchor] = (own ? target.slice(`${GITHUB}/blob/main/`.length) : target).split('#');
  const file = own ? path : path === '' ? source : normalize(join(dirname(source), path)).replace(/\/$/, '');
  if (!exists(file)) throw new Error(`${source} has a link to ${target}, and there is no such file`);
  const page = pages.get(`${file}#${anchor}`) ?? pages.get(file);
  const fits = page && !(file === 'README.md' && anchor && !pages.has(`${file}#${anchor}`));
  if (!fits) return `${GITHUB}/blob/main/${file}${anchor ? `#${anchor}` : ''}`;
  // The heading of a section of the README is the title of its page.
  const isTitle = file === 'README.md' && page.endsWith(`/${anchor}/`);
  return page + (anchor && !isTitle ? `#${anchor}` : '');
}

/// The first paragraph as plain text, for search engines and lists.
export function firstWords(body) {
  const paragraphs = body.split(/\n\s*\n/).map((part) => part.replace(/\s+/g, ' ').trim());
  const text = paragraphs.find((part) => part && !/^([#>|`-]|<)/.test(part)) ?? '';
  const plain = text.replace(/\[([^\]]+)\]\([^)]*\)/g, '$1').replace(/[*`]/g, '');
  if (plain.length <= 200) return plain;
  const sentence = plain.slice(0, 200).match(/^.+[.!?](?= )/)?.[0];
  return sentence ?? `${plain.slice(0, 200).replace(/\s\S*$/, '')} …`;
}

function lastChange(file) {
  const date = execFileSync('git', ['log', '-1', '--format=%cs', '--', file], { cwd: ROOT, encoding: 'utf8' });
  return date.trim();
}

function documents() {
  const inFolder = (folder) => {
    if (!existsSync(join(ROOT, folder))) return [];
    const names = readdirSync(join(ROOT, folder)).filter((name) => name.endsWith('.md'));
    return names.sort().map((name) => `${folder}/${name}`);
  };
  const files = [...inFolder('docs'), ...inFolder('docs/rfcs'), ...inFolder('docs/adr'), ...PROJECT];
  return [...new Set(files)].map((file) => {
    const text = readFileSync(join(ROOT, file), 'utf8');
    const title = text.match(/^# (.+)\n/)?.[1];
    if (!title) throw new Error(`${file} has to begin with its title, "# …"`);
    const body = text.slice(text.indexOf('\n') + 1).trim();
    const name = file.split('/').at(-1).replace(/\.md$/, '').toLowerCase().replaceAll('_', '-');
    const folder = folderOf(file);
    const route = name === 'readme' ? `/${folder}/` : `/${folder}/${name}/`;
    const order = PROJECT.includes(file) ? PROJECT.indexOf(file) + 1 : undefined;
    return { file, folder, title, body, route, order, status: body.match(/^- Status: \*\*(.+?)\*\*,? ?([\d-]*)/m) };
  });
}

function main() {
  const docs = documents();
  const [intro, ...parts] = sections(readFileSync(join(ROOT, 'README.md'), 'utf8'));
  const readme = parts
    .filter(({ title }) => !NOT_A_PAGE.includes(title))
    .map((part, i) => ({ ...part, file: 'README.md', folder: 'start', route: `/start/${slug(part.title)}/`, order: i + 1 }));

  const pages = new Map(docs.map(({ file, route }) => [file, route]));
  pages.set('README.md', '/');
  for (const { title, headings, route } of readme) {
    for (const anchor of [slug(title), ...headings]) pages.set(`README.md#${anchor}`, route);
  }
  const exists = (file) => existsSync(join(ROOT, file));
  const linked = (body, file) =>
    outsideOfCode(body, (line) => line.replace(/\]\(([^)\s]+)\)/g, (_, to) => `](${link(to, file, pages, exists)})`));

  for (const folder of ['start', 'guides', 'evidence', 'rfcs', 'adr', 'project']) {
    rmSync(join(OUT, folder), { recursive: true, force: true });
  }
  const write = ({ file, title, body, route, order }) => {
    const date = lastChange(file);
    // The first page of a folder has the order 0.
    const front = {
      title,
      description: firstWords(body),
      editUrl: `${GITHUB}/edit/main/${file}`,
      ...(date && { lastUpdated: date }),
      ...(order !== undefined && { sidebar: { order, ...(order === 0 && { label: 'Overview' }) } }),
    };
    // Whatever is JSON is YAML too. Only a date must not have quotes.
    const lines = Object.entries(front).map(([key, value]) =>
      `${key}: ${key === 'lastUpdated' ? value : JSON.stringify(value)}`);
    const isFirst = route.split('/').length === 3;
    const path = join(OUT, isFirst ? `${route}index.md` : `${route.slice(0, -1)}.md`);
    mkdirSync(dirname(path), { recursive: true });
    writeFileSync(path, `---\n${lines.join('\n')}\n---\n\n${linked(body, file)}\n`);
  };

  // The first page of these folders lists what is in them, so that nobody has to keep a list.
  const list = (folder) => {
    const entries = docs.filter((doc) => doc.folder === folder && !doc.file.endsWith('README.md'));
    return entries.map(({ title, route, status, body }) => {
      const words = status ? `${status[1]}${status[2] ? `, ${status[2]}` : ''}` : firstWords(body);
      return `- **[${title}](${GITHUB}/blob/main/${docs.find((doc) => doc.route === route).file})**<br/>${words}`;
    }).join('\n');
  };
  for (const doc of docs) {
    const isFirst = doc.file.endsWith('README.md');
    write(isFirst ? { ...doc, order: 0, body: `${doc.body}\n\n${list(doc.folder)}` } : doc);
  }
  readme.forEach(write);
  write({
    file: 'site/pages.mjs',
    title: 'Evidence',
    route: '/evidence/',
    order: 0,
    body: `What we measured, tried and attacked ourselves, each with its day, its machines and what failed. Nobody from outside has checked it yet.

${list('evidence')}`,
  });

  // What the README warns of stands on the first page in the same words.
  mkdirSync(GENERATED, { recursive: true });
  const warning = intro.body.match(/^> .*(\n> .*)*/m)?.[0].replace(/^> /gm, '');
  if (!warning) throw new Error('README.md no longer says at its beginning how far evapod is');
  writeFileSync(join(GENERATED, 'status.md'), `${linked(warning, 'README.md')}\n`);
  console.log(`${docs.length + readme.length + 1} pages from ${docs.length + 1} documents`);
}

if (process.argv[1] === fileURLToPath(import.meta.url)) main();
