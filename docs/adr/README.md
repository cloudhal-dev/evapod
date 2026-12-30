# Decisions

An ADR (architecture decision record) says in a page what was decided, why, and what it costs. It is for decisions that somebody would
ask about again in a year.

**An ADR or an RFC?** The protocol, the promise, the limits and the list of connectors need an [RFC](../rfcs/README.md): it is discussed and
accepted before there is code. Everything else that lasts, such as how the repository, the tests or the site work, gets an ADR, in the
same pull request as the change.

A new one is the next number and a name, `0003-short-name.md`, and begins like this:

```markdown
# ADR 0003: what was decided, as a sentence

- Status: **Accepted**, 2027-01-31

## Why

## Decision

## What it costs
```

An accepted one is not rewritten. When something else is decided, a new one says so, and the old one gets the status
`**Replaced**` with a link to it.
