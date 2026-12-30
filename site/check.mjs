// Looks at the finished site: every link inside of it leads somewhere, and it loads nothing from others.
import { readFileSync, readdirSync } from 'node:fs';
import { join, relative } from 'node:path';
import { fileURLToPath } from 'node:url';

const DIST = fileURLToPath(new URL('dist/', import.meta.url));
const HERE = 'https://evapod.cloudhal.dev';

export function mistakes(files, read) {
  const known = new Set(files.map((file) => `/${file}`));
  const pages = new Map();
  for (const file of files.filter((name) => name.endsWith('.html'))) {
    const html = read(file);
    const ids = new Set([...html.matchAll(/\sid="([^"]+)"/g)].map((found) => found[1]));
    pages.set(`/${file}`, { html, ids });
  }
  const found = [];
  for (const [page, { html }] of pages) {
    const address = new URL(page.replace(/index\.html$/, ''), HERE);
    for (const [tag, name] of html.matchAll(/<([a-z][a-z0-9-]*)\b[^>]*>/g)) {
      // The page for "not found" names an address of its own, which is none.
      if (tag.includes('rel="canonical"')) continue;
      for (const [, attribute, raw] of tag.matchAll(/\s(href|src)="([^"]*)"/g)) {
        const to = new URL(raw.replaceAll('&amp;', '&'), address);
        const isLoaded = attribute === 'src' || (name === 'link' && /rel="(stylesheet|preload|modulepreload|icon)/.test(tag));
        if (to.origin !== HERE) {
          if (isLoaded && to.protocol !== 'data:') found.push(`${page} loads ${raw} from others`);
          continue;
        }
        const path = decodeURIComponent(to.pathname);
        const file = path.endsWith('/') ? `${path}index.html` : path;
        const anchor = decodeURIComponent(to.hash.slice(1));
        if (!known.has(file)) found.push(`${page} has a link to ${raw}, and there is nothing`);
        else if (anchor && pages.has(file) && !pages.get(file).ids.has(anchor)) {
          found.push(`${page} has a link to ${raw}, and that page has no such heading`);
        }
      }
    }
  }
  return found;
}

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  const entries = readdirSync(DIST, { recursive: true, withFileTypes: true }).filter((entry) => entry.isFile());
  const files = entries.map((entry) => relative(DIST, join(entry.parentPath, entry.name)));
  const found = mistakes(files, (file) => readFileSync(join(DIST, file), 'utf8'));
  found.forEach((mistake) => console.error(mistake));
  console.log(`${files.length} files, ${found.length} mistakes`);
  process.exitCode = found.length ? 1 : 0;
}
