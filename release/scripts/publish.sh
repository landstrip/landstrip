# SPDX-License-Identifier: Apache-2.0 OR MIT
# Copyright (c) 2026 Orgwide Contributors
# shellcheck shell=bash

die() {
  printf '%s: %s\n' "$target" "$1" >&2
  exit 1
}

check_branch() {
  git -C "$root/$1" symbolic-ref HEAD | cmp -s - "$work/$1.branch" ||
    die "$1: branch changed after verification"
}

check_push_destination() {
  git -C "$root/$1" remote get-url --push --all origin | cmp -s - "$work/$1.origin" ||
    die "$1: expected a single push URL matching the verified origin"
}

verify_peers() {
  local repo remote branch
  "${ORGWIDE:-orgwide}" -C "$root" "${ORGWIDE_CONFIG:-landstrip/orgwide.kdl}" verify
  for repo in "${repos[@]}"; do
    if [[ $1 == initial ]]; then
      branch=$(git -C "$root/$repo" symbolic-ref HEAD)
      [[ $branch == refs/heads/?* ]] || die "$repo: expected a local branch"
      printf '%s\n' "$branch" >"$work/$repo.branch"
      if [[ $target == push ]]; then
        git -C "$root/$repo" remote get-url origin >"$work/$repo.origin"
      fi
    else
      check_branch "$repo"
    fi
    if [[ $target == push ]]; then
      check_push_destination "$repo"
    elif [[ $target == release && $1 == initial ]]; then
      [[ -z $(git -C "$repo" tag --list "$version") ]] || die "$repo: $tag exists"
      remote=$(git -C "$repo" ls-remote --refs origin "$tag")
      [[ -z $remote ]] || die "$repo: origin already has $tag"
      [[ ! -e $repo/.git/releases/$version ]] || die "$repo: release assets already exist"
    fi
  done
}

# Use each peer's signing configuration, including repository-local SSH keys.
copy_signing_config() {
  local key value
  for key in user.name user.email user.signingkey gpg.format gpg.program gpg.ssh.program \
    gpg.ssh.allowedSignersFile gpg.ssh.revocationFile gpg.openpgp.program gpg.x509.program; do
    if value=$(git -C "$root/$1" config --get "$key"); then
      git -C "$work/$1" config "$key" "$value"
    fi
  done
}

check_publishers() {
  local repo workflow
  for repo in "${repos[@]}"; do
    [[ $("$GH" api "repos/landstrip/$repo" --jq .permissions.push) == true ]] ||
      die "$repo: GitHub write access required"
    if [[ $repo != landstrip ]]; then
      workflow=publish-npm.yml
      [[ $repo != "$site" ]] || workflow=publish-site.yml
      [[ $("$GH" api "repos/landstrip/$repo/actions/workflows/$workflow" --jq .state) == active ]] ||
        die "$repo: enable $workflow"
    fi
    "$MAKE" -C "$work/$repo" publish-check VERSION="$version" ASSETS="$work/assets/$repo"
  done
}

release_changelog() {
  local previous=$1 repo dir head base entries
  local log=(log --no-merges --no-show-signature --no-decorate --no-notes
             --no-color --encoding=UTF-8)
  [[ $previous =~ $version_pattern ]] || die 'expected previous version X.Y.Z'
  printf '\nChanges since %s\n' "$previous"
  : >"$work/authors"
  for repo in "${repos[@]}"; do
    dir=$root/$repo
    head=$(<"$work/$repo.head")
    base=$(git -C "$dir" rev-parse --verify "refs/tags/$previous^{commit}") ||
      die "$repo: missing release tag $previous"
    git -C "$dir" merge-base --is-ancestor "$base" "$head" ||
      die "$repo: $previous is not an ancestor of $head"
    printf '\n**%s**\n\n' "$repo"
    entries=$(git -C "$dir" "${log[@]}" --format='- %s (%an)' "$base..$head" --)
    printf '%s\n' "${entries:-- No source changes.}"
    git -C "$dir" "${log[@]}" --format='- %an' "$base..$head" -- >>"$work/authors"
  done
  printf '\nAuthors\n\n'
  sort -u "$work/authors"
}

release_notes() {
  local repo
  printf 'Landstrip %s\n\n' "$version"
  for repo in "${repos[@]}"; do
    printf '%s: %s\n' "$repo" "$(<"$work/$repo.oid")"
  done
  cat "$work/changelog" || return 1
  printf '\n'
  (cd "$work/assets/$1" && shasum -a 256 -- *)
}

coordinate_release() {
  local repo dir branch oid object remote verified expected actual previous
  mkdir "$work/assets"
  for repo in "${repos[@]}"; do
    dir=$root/$repo
    git -C "$dir" verify-tag "$tag"
    object=$(git -C "$dir" rev-parse "$tag")
    oid=$(git -C "$dir" rev-parse "$tag^{commit}")
    printf '%s\n' "$oid" >"$work/$repo.oid"
    printf '%s\n' "$object" >"$work/$repo.tag"
    branch=$(<"$work/$repo.branch")
    remote=$(git -C "$dir" ls-remote --refs origin "$tag")
    if [[ $target == push ]]; then
      [[ $(git -C "$dir" rev-parse HEAD) == "$oid" ]] || die "$repo: HEAD differs from $version"
      [[ -z $remote || $remote == "$object"$'\t'"$tag" ]] || die "$repo: conflicting remote tag"
      push_pair "$repo" --dry-run
    else
      [[ $remote == "$object"$'\t'"$tag" ]] || die "$repo: missing or conflicting remote tag"
      remote=$(git -C "$dir" ls-remote --exit-code --refs origin "$branch")
      git -C "$dir" merge-base --is-ancestor "$oid" "${remote%%$'\t'*}" ||
        die "$repo: fetch and verify that origin/$branch includes $version"
      verified=$("$GH" api "repos/landstrip/$repo/git/tags/$object" \
        --jq 'select(.verification.verified and .object.type == "commit") | .object.sha')
      [[ $verified == "$oid" ]] || die "$repo: GitHub has not verified $version"
    fi

    cp -R "$dir/.git/releases/$version" "$work/assets/$repo"
    git clone --quiet --no-local --no-checkout --no-tags -- "$dir" "$work/$repo"
    git -C "$work/$repo" fetch --quiet --no-tags origin "$tag:$tag"
    [[ $(git -C "$work/$repo" rev-parse "$tag") == "$object" ]] ||
      die "$repo: tag changed during verification"
    git -C "$work/$repo" checkout --quiet --detach "$oid"
    git -C "$work/$repo" remote set-url origin "$(git -C "$dir" remote get-url origin)"
    copy_signing_config "$repo"
  done

  case $version in
    0.28.1|0.28.2|0.28.3) : >"$work/changelog" ;;
    *)
      for repo in "${repos[@]}"; do
        oid=$(<"$work/$repo.oid")
        # These site tags predate dedicated release commits.
        if [[ $repo != "$site" || $version != 0.28.[4-6] ]]; then
          oid=$(git -C "$root/$repo" rev-parse --verify "$oid^")
        fi
        printf '%s\n' "$oid" >"$work/$repo.head"
      done
      oid=$(<"$work/landstrip-node.head")
      previous=$(git -C "$root/landstrip-node" show "$oid:package.json" | jq -er '.version | strings')
      release_changelog "$previous" >"$work/changelog"
      ;;
  esac

  for repo in "${repos[@]}"; do
    expected=$(release_notes "$repo")
    actual=$(git -C "$work/$repo" for-each-ref --format='%(contents:subject)%0a%0a%(contents:body)' "$tag")
    [[ $actual == "$expected" ]] || die "$repo: signed release inputs differ"
  done
  check_publishers
  verify_peers final
  for repo in "${repos[@]}"; do
    if [[ $target == push ]]; then
      push_pair "$repo"
    else
      check_branch "$repo"
      "$MAKE" -C "$work/$repo" publish VERSION="$version" ASSETS="$work/assets/$repo"
    fi
  done
}

push_pair() {
  local repo=$1 branch oid object
  shift
  branch=$(<"$work/$repo.branch")
  oid=$(<"$work/$repo.oid")
  object=$(<"$work/$repo.tag")
  check_branch "$repo"
  check_push_destination "$repo"
  git -C "$root/$repo" -c remote.origin.mirror=false push --atomic --no-force \
    --no-follow-tags --recurse-submodules=no "$@" origin "$oid:$branch" "$object:$tag"
}
