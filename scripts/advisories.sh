#!/bin/bash
# Lists published advisories of iroh and noq that are not in scripts/advisories-read.txt.
# Usage: advisories.sh [--open-issues]    Needs the GitHub CLI.
#
# With --open-issues it opens an issue for each one, unless there is one already, open or closed.
# After somebody has looked at an advisory, its id goes into the list with what was found.
set -euo pipefail
cd "$(dirname "$0")"

new=0
for project in iroh noq; do
  # Into a variable first, so that a failed request ends the script and does not look like "none".
  found=$(gh api --paginate "repos/n0-computer/$project/security-advisories?state=published&per_page=100" \
    --jq '.[] | [.ghsa_id, .severity] | @tsv')
  while read -r id severity; do
    [ -n "$id" ] || continue
    grep -q "^$id " advisories-read.txt && continue
    new=$((new + 1))
    echo "new: $id ($project, $severity)"
    [ "${1:-}" = --open-issues ] || continue
    known=$(gh issue list --state all --search "$id in:title" --json number --jq length)
    [ "$known" = 0 ] || continue
    # Only the id and the severity, never the text of the advisory: that is somebody else's.
    gh issue create --label security --title "$project advisory $id ($severity)" --body "\
https://github.com/n0-computer/$project/security/advisories/$id

- [ ] Is the version in \`Cargo.lock\` affected, the way evapod uses it?
- [ ] If it is: update. For high and critical ones within 72 hours (RFC 0001, section 10).
- [ ] Add the id to \`scripts/advisories-read.txt\` with what was found."
  done <<<"$found"
done
echo "$new new"
