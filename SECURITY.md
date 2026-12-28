# Security

evapod puts a machine on the internet, so a defect here can hurt people. Reports are welcome, also while there is
no release.

## Report a vulnerability

**Do not open a public issue.** Use GitHub's private form:
https://github.com/cloudhal-dev/evapod/security/advisories/new

Say which commit you looked at, how to repeat it, what an attacker gains, and whether anybody else knows.

You get an answer that the report has arrived, then an assessment, and credit in the advisory if you want it.
Please leave us time for a fix before you publish. Test only on machines that are yours.

## Which versions get fixes

There is no release yet, so fixes go to `main`. From the first release on, the newest one gets them.

## What counts

- reading or changing a visitor's traffic at the gateway, or as another agent
- serving a host name that belongs to another key
- reaching an origin or a path that no rule names
- making an origin believe a false visitor address
- one visitor or one agent that stops the gateway or shuts others out, below the limits in
  [RFC 0001, section 8](docs/rfcs/0001-evapod.md)
- leaking a key or a token

Known and accepted: whoever controls the gateway or the DNS can obtain a certificate of their own. RFC 0001,
section 6, says what helps against it.

## Dependencies

evapod is built on iroh, whose advisories the usual tools do not list. A daily job reads them from their source
and opens an issue for each one that nobody has looked at yet ([`scripts/advisories.sh`](scripts/advisories.sh)).
