#!/bin/sh
# Write the public tree (committed files at HEAD minus scripts/public-exclude.txt) into an empty DIR.
# Shared by export-public.sh and sync-public.sh so the two can never disagree.
set -eu
out=${1:?usage: public-tree.sh EMPTY_DIR}
root=$(git rev-parse --show-toplevel)
mkdir -p "$out"
git -C "$root" archive --format=tar HEAD | tar -x -C "$out"
grep -v '^[[:space:]]*\(#\|$\)' "$root/scripts/public-exclude.txt" | while IFS= read -r pat; do
  # shellcheck disable=SC2086 # globs like docs/REVIEW-*.md must expand
  (cd "$out" && rm -rf -- ${pat%/})
done
# refuse to continue if anything private slipped through
for pat in research site docs/PLAN.md docs/ORG-RULES.md .github/workflows/site.yml; do
  [ ! -e "$out/$pat" ] || { echo "public-tree: $pat is still present, refusing" >&2; exit 1; }
done
# public-tree.sh itself is harmless and stays public so the export is reproducible
