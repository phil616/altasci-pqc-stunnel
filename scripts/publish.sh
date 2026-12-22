#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
set -euo pipefail
assets=${1:?Missing asset directory}
notes=${2:?Missing release notes}
tag=${3:?Missing tag}
commit=${4:?Missing commit}

# Keep assets private until the staged draft has been downloaded and verified.
releases=$(gh api --paginate "repos/$GITHUB_REPOSITORY/releases?per_page=100" --jq '.[] | {tag_name, draft, target_commitish}')
existing=$(jq -cs --arg tag "$tag" 'map(select(.tag_name == $tag)) | first // empty' <<< "$releases")
if [[ -z $existing ]]; then
  git_refs=$(git ls-remote --tags "$GITHUB_SERVER_URL/$GITHUB_REPOSITORY.git" "refs/tags/$tag")
  if [[ -n $git_refs ]]; then
    echo "Tag already exists: $tag" >&2
    exit 1
  fi
  gh release create "$tag" --draft --title "$tag" --notes-file "$notes" --target "$commit"
elif ! jq -e --arg commit "$commit" '.draft and .target_commitish == $commit' <<< "$existing" >/dev/null; then
  echo "Release already exists or the draft targets another commit: $tag" >&2
  exit 1
fi

uploaded=$(gh release view "$tag" --json assets --jq '.assets[].name')
for asset in "$assets"/*; do
  if ! grep -Fxq "$(basename "$asset")" <<< "$uploaded"; then
    gh release upload "$tag" "$asset"
  fi
done

staged=$(mktemp -d)
trap 'rm -f -- "$staged"/*; rmdir -- "$staged"' EXIT
gh release download "$tag" --dir "$staged"
diff -qr "$assets" "$staged"
(cd "$staged" && sha256sum --check --strict SHA256SUMS)
gh release edit "$tag" --draft=false --latest
