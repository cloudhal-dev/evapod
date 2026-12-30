import assert from 'node:assert/strict';
import { test } from 'node:test';
import { mistakes } from './check.mjs';
import { firstWords, link, sections, slug } from './pages.mjs';

const GITHUB = 'https://github.com/cloudhal-dev/evapod/blob/main';
const pages = new Map([
  ['README.md', '/'],
  ['README.md#setting-up', '/start/setting-up/'],
  ['README.md#blocked-udp', '/start/setting-up/'],
  ['docs/service.md', '/guides/service/'],
]);
const files = ['README.md', 'LICENSE', 'docs/service.md', 'docs/moving.md', 'service'];
const to = (target, source = 'docs/moving.md') => link(target, source, pages, (file) => files.includes(file));

test('a link between documents becomes a link between pages', () => {
  assert.equal(to('service.md#backups'), '/guides/service/#backups');
  assert.equal(to('docs/service.md', 'README.md'), '/guides/service/');
  assert.equal(to(`${GITHUB}/docs/service.md`), '/guides/service/');
  assert.equal(to('../README.md'), '/');
});

test('a link into the README finds the page of that section', () => {
  assert.equal(to('../README.md#setting-up'), '/start/setting-up/');
  assert.equal(to('#blocked-udp', 'README.md'), '/start/setting-up/#blocked-udp');
  // This section has no page.
  assert.equal(to('../README.md#licence'), `${GITHUB}/README.md#licence`);
});

test('what is not on the site is shown on GitHub, and other sites stay as they are', () => {
  assert.equal(to('../LICENSE'), `${GITHUB}/LICENSE`);
  assert.equal(to('../service/'), `${GITHUB}/service`);
  assert.equal(to('https://letsencrypt.org'), 'https://letsencrypt.org');
  assert.equal(to('mailto:a@example.com'), 'mailto:a@example.com');
});

test('a link to a file that is gone is an error that names both', () => {
  assert.throws(() => to('gone.md'), /docs\/moving\.md has a link to gone\.md/);
});

test('a comment in a block of code is no heading', () => {
  const text = 'Before\n\n## One\n\n```bash\n## no heading\n```\n\n### Deeper\n\n## Two\n\nEnd';
  const parts = sections(text);
  assert.deepEqual(parts.map(({ title }) => title), [null, 'One', 'Two']);
  assert.deepEqual(parts[1].headings, ['deeper']);
  assert.equal(parts[1].body, '```bash\n## no heading\n```\n\n## Deeper');
  assert.equal(parts[2].body, 'End');
});

test('headings are named as GitHub names them', () => {
  assert.equal(slug('Two ways out, and you choose'), 'two-ways-out-and-you-choose');
  assert.equal(slug('From crates.io'), 'from-cratesio');
});

test('a description is the first paragraph without its marks', () => {
  assert.equal(firstWords('- Status: x\n\n**Bold** and [a link](x.md),\nnext line.'), 'Bold and a link, next line.');
  assert.ok(firstWords('word '.repeat(100)).length <= 202);
});

test('the check finds dead links, missing headings and what comes from others', () => {
  const site = {
    'index.html': '<a href="/a/#there">x</a><a href="/a/#gone">x</a><a href="/gone/">x</a><a href="https://example.com">x</a>',
    'a/index.html': '<h2 id="there">x</h2><script src="https://example.com/x.js"></script><a href="../">x</a>',
  };
  const found = mistakes(Object.keys(site), (file) => site[file]);
  assert.equal(found.length, 3, found.join('\n'));
  assert.match(found.join('\n'), /#gone.*\n.*\/gone\/.*\n.*from others/);
});
