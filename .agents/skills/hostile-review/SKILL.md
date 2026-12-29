---
name: hostile-review
description: Lets agents who did not write a change try to break it. Use it before merging anything about keys, rights, certificates, request parsing, limits, files that must survive, or guides that people follow word by word.
---

# A hostile review

Whoever wrote a change sees what it should do. So ask one or two agents who have not seen how it came about.

Give each of them:
- the diff and the files, and **the claims as sentences that can be wrong**: "no request without the key reaches the origin";
- the order to refute them, and where to look: order of operations at a crash, two at the same time, missing limits, HTTP/1.1 against HTTP/2,
  what others on the machine can read, what a stolen file is good for;
- the borders: read only in the repository, experiments in a folder of their own, only machines that are ours, no network
  beyond that;
- the form of the answer: worst first, file and line, a concrete case, proven or only read, and for each claim whether it holds.

Do not tell them what you think of the change.

Then check each finding yourself before you change anything; they are wrong at times. Fix it with a test, or say in the pull
request why not. Write into the pull request how many there were and what became of them. When a fix is large, let them
look again.

What counts as harmful is in `SECURITY.md`. A finding in the change itself is fixed before anybody
runs it, so the pull request may name it. One in code that is on `main` already is a vulnerability, also without a release: take the
private way in `SECURITY.md`, and write nothing about it in public.
