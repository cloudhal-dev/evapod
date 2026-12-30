# ADR 0002: the tests on Macs are not required for merging

- Status: **Accepted**, 2026-12-29

## Why

GitHub often has no Mac for a job, sometimes for hours. While the tests there were required, finished work waited for a machine and not for a
result.

## Decision

The tests run on Macs with Apple's and with Intel's processors for every pull request and for `main`, but only those on Linux have to
pass before a merge. Whoever merges looks at the Macs separately and says why one is red.

## What it costs

A defect that shows only on a Mac can reach `main`. So before a release they have to be green, or it is known why they are not.
