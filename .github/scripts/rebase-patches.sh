#!/usr/bin/env bash
#
# Replays this fork's patches (everything on HEAD that upstream does not have) onto an
# upstream release tag. Works on the local checkout only; it never pushes.
#
#   .github/scripts/rebase-patches.sh v26.11.9
#
# Conflicts limited to go.mod/go.sum are resolved automatically: upstream's files win and
# the modules the patch added or raised are applied again. Any other conflict aborts the
# rebase, leaves HEAD where it was, and exits 2.

set -euo pipefail

TAG="${1:?usage: rebase-patches.sh <upstream tag>}"
BASE="$(git merge-base HEAD "$TAG")"
SUMMARY="${GITHUB_STEP_SUMMARY:-/dev/null}"
export GIT_EDITOR=true

requires() { go mod edit -json "$1" | jq -r '.Require[]? | "\(.Path) \(.Version)"'; }

resolve_go_mod() {
  local tmp path version current
  tmp="$(mktemp -d)"
  git show REBASE_HEAD^:go.mod > "$tmp/before.mod"
  git show REBASE_HEAD:go.mod > "$tmp/after.mod"
  # HEAD is the new base plus the patches replayed so far.
  git checkout HEAD -- go.mod go.sum

  requires "$tmp/before.mod" | sort > "$tmp/before"
  requires "$tmp/after.mod" | sort > "$tmp/after"
  comm -13 "$tmp/before" "$tmp/after" > "$tmp/changed"
  requires go.mod > "$tmp/ours"

  while read -r path version; do
    current="$(awk -v p="$path" '$1 == p { print $2 }' "$tmp/ours")"
    # Never downgrade something upstream has already moved past.
    if [ -z "$current" ] || [ "$(printf '%s\n%s\n' "$current" "$version" | sort -V | tail -1)" = "$version" ]; then
      go mod edit -require="$path@$version"
    fi
  done < "$tmp/changed"
  rm -rf "$tmp"
  go mod tidy
  git add go.mod go.sum
}

echo "Replaying $(git rev-list --count "$BASE..HEAD") patches from $(git describe --tags --always "$BASE") onto $TAG"

if ! git rebase --onto "$TAG" "$BASE"; then
  while [ -d "$(git rev-parse --git-path rebase-merge)" ]; do
    PATCH="$(git log -1 --format='%h %s' REBASE_HEAD)"
    CONFLICTS="$(git diff --name-only --diff-filter=U)"
    OTHER="$(grep -vxE 'go\.(mod|sum)' <<< "$CONFLICTS" || true)"

    if [ -z "$CONFLICTS" ] || [ -n "$OTHER" ]; then
      git rebase --abort
      {
        echo "### Patches do not apply to $TAG"
        echo
        echo "Stopped at \`$PATCH\`. Files to resolve by hand:"
        echo
        sed 's/.*/- `&`/' <<< "${OTHER:-unknown, see the log}"
      } | tee -a "$SUMMARY"
      exit 2
    fi

    echo "Resolving go.mod/go.sum for: $PATCH"
    if ! (set -e; resolve_go_mod); then
      git rebase --abort
      echo "### go.mod could not be resolved for \`$PATCH\` on $TAG" | tee -a "$SUMMARY"
      exit 2
    fi
    if git diff --cached --quiet; then git rebase --skip || true; else git rebase --continue || true; fi
  done
fi

git merge-base --is-ancestor "$TAG" HEAD || { echo "rebase did not finish"; exit 1; }
echo "Patched branch is now $(git rev-parse --short HEAD) on $TAG"
