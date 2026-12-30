# ADR 0001: the site is made from the documents of the repository

- Status: **Accepted**, 2026-12-31

## Why

People should read about installing, the measurements, the RFCs and the decisions without knowing their way around a repository. A second
copy of the documents would soon say something else than the first.

## Decision

- The Markdown files of the repository are the only source. `site/pages.mjs` makes the pages from them: one for each file in `docs/`, one
  for each section of the README, and the lists of evidence, RFCs and ADRs. A new file appears by itself.
- [Starlight](https://starlight.astro.build) turns them into a site with a search that runs in the reader's browser.
- A pull request that changes a document builds the site. It fails when a link leads nowhere. What is merged into `main` is
  published a few minutes later at `evapod.cloudhal.dev`.
- GitHub Pages serves it. The repository is there already, so this needs no key and no further account.
- The site loads nothing from others: no fonts, no scripts, no counting of visitors.

## What it costs

- The site shows `main`. Somebody who runs an older version may read about something that it does not have yet.
- `site/` brings npm packages into the repository. They are never part of evapod, their versions are pinned, and none of their install
  scripts run.
- A heading in the README is also an address. Whoever renames one breaks links from elsewhere.
- GitHub Pages cannot send headers of our own, and GitHub sees the addresses of the readers.
