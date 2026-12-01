#!/usr/bin/env bash
# SPDX-License-Identifier: FSL-1.1-MIT
# Copyright (c) 2026 Cua AI, Inc.
set -euo pipefail

# Never replace the bytes of a public release. Flip pins the manifest digest,
# and download URLs for a tag must always serve those bytes.
endpoint="repos/$GITHUB_REPOSITORY/releases"
if ! gh release view "$TAG" --repo "$GITHUB_REPOSITORY" >/dev/null 2>&1; then
  gh release create "$TAG" --repo "$GITHUB_REPOSITORY" --verify-tag --draft \
    --title "cua-spacesd $VERSION" --notes "cua-spacesd $VERSION release assets."
fi
draft_id=$(gh api --paginate "$endpoint?per_page=100" --jq \
  ".[] | select(.tag_name == \"$TAG\" and .draft) | .id")
if [[ ! "$draft_id" =~ ^[0-9]+$ ]]; then
  echo "::error::$TAG is already public or there is no unique draft for it. Use a new version."
  exit 1
fi

gh release upload "$TAG" release/* --clobber --repo "$GITHUB_REPOSITORY"
(cd release && sha256sum -- * | LC_ALL=C sort -k2) > expected-assets
gh api --paginate "$endpoint/$draft_id/assets?per_page=100" \
  --jq '.[] | "\(.digest | ltrimstr("sha256:"))  \(.name)"' \
  | LC_ALL=C sort -k2 > uploaded-assets
diff -u expected-assets uploaded-assets

{
  printf 'Built by cd-cua-spacesd.yml at %s (%s).\n\n' "$GITHUB_REF" "$GITHUB_SHA"
  printf 'SHA256SUMS and each payload carry a keyless Sigstore signature.\n\n'
  if compgen -G 'signing/*.txt' >/dev/null; then
    echo 'Native platform signing:'
    sed -e 's/UNSIGNED/no publisher OS signature/' -e 's/^/- /' signing/*.txt
  fi
  if [[ -s runsc-data/DRIVER-NOTES.md ]]; then
    printf '\n## Linux GPU drivers supported by Flip’s gVisor build\n\n'
    cat runsc-data/DRIVER-NOTES.md
  fi
} > notes.md

gh release edit "$TAG" --repo "$GITHUB_REPOSITORY" --draft=false --latest=false \
  --prerelease="$PRERELEASE" --notes-file notes.md
state=$(gh api "$endpoint/$draft_id" --jq '[.draft, .prerelease] | @tsv')
test "$state" = "$(printf 'false\t%s' "$PRERELEASE")"

# Release Please may leave another draft without the tagged release's name.
for id in $(gh api --paginate "$endpoint?per_page=100" \
  --jq ".[] | select(.draft and (.tag_name | startswith(\"untagged-\")) and .name == \"cua-spacesd: v$VERSION\") | .id"); do
  gh api -X DELETE "$endpoint/$id"
done
