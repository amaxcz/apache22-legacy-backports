#!/bin/bash
set -euo pipefail

repo="${GITHUB_REPOSITORY:?GITHUB_REPOSITORY is required}"
command -v gh >/dev/null 2>&1 || { echo "::error::gh CLI is required." >&2; exit 1; }
revision=$(git rev-parse HEAD)
allow_release_fallback=${ALLOW_RELEASE_FALLBACK:-false}
if [[ "$allow_release_fallback" != true && "$allow_release_fallback" != false ]]; then
  echo "::error::ALLOW_RELEASE_FALLBACK must be true or false." >&2
  exit 1
fi
allow_missing_sanitizer=${ALLOW_MISSING_SANITIZER:-false}
if [[ "$allow_missing_sanitizer" != true && "$allow_missing_sanitizer" != false ]]; then
  echo "::error::ALLOW_MISSING_SANITIZER must be true or false." >&2
  exit 1
fi
reuse_published_packages=${REUSE_PUBLISHED_PACKAGES:-false}
if [[ "$reuse_published_packages" != true && "$reuse_published_packages" != false ]]; then
  echo "::error::REUSE_PUBLISHED_PACKAGES must be true or false." >&2
  exit 1
fi
if [[ "$reuse_published_packages" == true && "$allow_release_fallback" != true ]]; then
  echo "::error::Site-only package reuse requires checksum-verified release fallback." >&2
  exit 1
fi
mkdir -p debs
if [[ "$reuse_published_packages" == true ]]; then
  sanitizer=
  printf 'site-only\n' > debs/sanitizer.status
  printf 'site-only\n' > debs/publication.mode
  WHEEZY_RUN=
  PRECISE_RUN=
  export WHEEZY_RUN PRECISE_RUN
  echo "Using checksum-verified published packages for a site-only update; sanitizer and package release gates are not part of this mode."
else
  printf 'release\n' > debs/publication.mode
  sanitizer_workflow_id=$(gh workflow list --all --json id,path \
    --jq '.[] | select(.path == ".github/workflows/sanitizer-check.yml") | .id' | head -n 1)
  if [[ ! "$sanitizer_workflow_id" =~ ^[0-9]+$ ]]; then
    echo "::error::Could not resolve sanitizer-check.yml workflow ID." >&2
    exit 1
  fi
  sanitizer=
  sanitizer_runs=$(gh run list -R "$repo" --workflow="$sanitizer_workflow_id" \
    --branch main --commit "$revision" --limit 100 --json databaseId,headSha,headBranch,conclusion \
    --jq '.[] | select(.headSha == "'"$revision"'" and .headBranch == "main" and .conclusion == "success") | .databaseId')
  while IFS= read -r candidate; do
    [[ "$candidate" =~ ^[0-9]+$ ]] || continue
    jobs=$(gh api --paginate "repos/$repo/actions/runs/$candidate/jobs" \
      --jq '.jobs[] | [.name, .conclusion] | @tsv')
    matrix_ok=true
    for profile in gcc-asan-ubsan clang-asan-ubsan clang-asan-ubsan-worker \
      clang-asan-ubsan-event clang-tsan-worker clang-tsan-event gcc-asan-ubsan-itk; do
      expected_job="sanitizers ($profile)"
      if ! printf '%s\n' "$jobs" | grep -Fxq "$expected_job$(printf '\t')success"; then
        matrix_ok=false
        break
      fi
    done
    if [[ "$matrix_ok" == true ]]; then
      sanitizer=$candidate
      break
    fi
  done <<< "$sanitizer_runs"
  if [[ -z "$sanitizer" && "$allow_release_fallback" != true && "$allow_missing_sanitizer" != true ]]; then
    echo "::error::No successful sanitizer run for this revision." >&2
    exit 1
  fi
  if [[ -n "$sanitizer" ]]; then
    printf 'passed:%s\n' "$sanitizer" > debs/sanitizer.status
  elif [[ "$allow_missing_sanitizer" == true ]]; then
    printf 'skipped-manual\n' > debs/sanitizer.status
    echo "::warning::Sanitizer gate explicitly skipped for this manual publication."
  else
    printf 'scheduled-fallback\n' > debs/sanitizer.status
  fi
fi

fallback_wheezy_tag=
fallback_precise_tag=
fallback_revision=
release_pair_selected=false
if [[ "${WHEEZY_RUN:-}" == release:* || "${PRECISE_RUN:-}" == release:* ]]; then
  [[ "${WHEEZY_RUN:-}" == release:* && "${PRECISE_RUN:-}" == release:* ]] || {
    echo "::error::A published release fallback must contain both suites." >&2
    exit 1
  }
  fallback_wheezy_tag=${WHEEZY_RUN#release:}
  fallback_precise_tag=${PRECISE_RUN#release:}
  [[ "$fallback_wheezy_tag" =~ ^wheezy-[A-Za-z0-9.+-]+$ &&
     "$fallback_precise_tag" =~ ^precise-[A-Za-z0-9.+-]+$ ]] || {
    echo "::error::Invalid published release pair in build metadata." >&2
    exit 1
  }
  fallback_wheezy_revision=$(gh api "repos/$repo/commits/$fallback_wheezy_tag" --jq '.sha')
  fallback_precise_revision=$(gh api "repos/$repo/commits/$fallback_precise_tag" --jq '.sha')
  [[ -n "$fallback_wheezy_revision" && "$fallback_wheezy_revision" == "$fallback_precise_revision" ]] || {
    echo "::error::Published Wheezy and Precise tags do not point to the same revision." >&2
    exit 1
  }
  comparison=$(gh api "repos/$repo/compare/$fallback_wheezy_revision...$revision" --jq '.status')
  [[ "$comparison" == ahead || "$comparison" == identical ]] || {
    echo "::error::Published package pair is not an ancestor of the current main revision." >&2
    exit 1
  }
  fallback_revision=$fallback_wheezy_revision
  allow_release_fallback=true
  release_pair_selected=true
fi
if [[ "$allow_release_fallback" == true ]]; then
  if [[ "$release_pair_selected" == true ]]; then
    echo "Using the checksum-verified published release pair $fallback_wheezy_tag / $fallback_precise_tag from $fallback_revision."
  else
  wheezy_tags=$(gh api "repos/$repo/releases?per_page=100" --paginate \
    --jq '.[] | select(.tag_name | startswith("wheezy-")) | .tag_name')
  precise_tags=$(gh api "repos/$repo/releases?per_page=100" --paginate \
    --jq '.[] | select(.tag_name | startswith("precise-")) | .tag_name')
  mapfile -t wheezy_tags <<< "$wheezy_tags"
  mapfile -t precise_tags <<< "$precise_tags"
  declare -A precise_revisions
  for precise_tag in "${precise_tags[@]}"; do
    [[ -n "$precise_tag" ]] || continue
    [[ "$precise_tag" =~ ^precise-[A-Za-z0-9.+-]+$ ]] || {
      echo "::error::Unexpected Precise release tag: $precise_tag" >&2
      exit 1
    }
    precise_revisions["$precise_tag"]=$(gh api "repos/$repo/commits/$precise_tag" --jq '.sha')
  done
  for wheezy_tag in "${wheezy_tags[@]}"; do
    [[ -n "$wheezy_tag" ]] || continue
    [[ "$wheezy_tag" =~ ^wheezy-[A-Za-z0-9.+-]+$ ]] || {
      echo "::error::Unexpected Wheezy release tag: $wheezy_tag" >&2
      exit 1
    }
    wheezy_revision=$(gh api "repos/$repo/commits/$wheezy_tag" --jq '.sha')
    for precise_tag in "${precise_tags[@]}"; do
      [[ -n "$precise_tag" ]] || continue
      precise_revision=${precise_revisions["$precise_tag"]}
      if [[ "$wheezy_revision" == "$precise_revision" ]]; then
        comparison=$(gh api "repos/$repo/compare/$wheezy_revision...$revision" --jq '.status')
        if [[ "$comparison" == ahead || "$comparison" == identical ]]; then
          fallback_wheezy_tag=$wheezy_tag
          fallback_precise_tag=$precise_tag
          fallback_revision=$wheezy_revision
          break 2
        fi
      fi
    done
  done
  if [[ -z "$fallback_wheezy_tag" || -z "$fallback_precise_tag" ]]; then
    echo "::error::No checksum-published Wheezy/Precise release pair is on the current main history." >&2
    exit 1
  fi
  echo "Using published package pair from $fallback_revision for scheduled repository metadata refresh."
  fi
fi

release_fallback() {
  local suite=$1 tag target
  case "$suite" in
    wheezy) tag=$fallback_wheezy_tag ;;
    precise) tag=$fallback_precise_tag ;;
    *) echo "::error::Unknown release suite: $suite" >&2; return 1 ;;
  esac
  target=$(gh api "repos/$repo/commits/$tag" --jq '.sha')
  [[ "$target" == "$fallback_revision" ]] || {
    echo "::error::Release tag $tag no longer points to the selected package revision." >&2
    return 1
  }
  local stage backup
  stage=$(mktemp -d "debs/.${suite}.download.XXXXXX")
  backup="debs/.${suite}.backup.$$"
  if ! gh release download "$tag" -R "$repo" -D "$stage"; then
    echo "::error::Failed to download release $tag." >&2
    rm -rf "$stage"
    return 1
  fi
  if [[ ! -s "$stage/SHA256SUMS" ]]; then
    echo "::error::Release $tag has no SHA256SUMS." >&2
    rm -rf "$stage"
    return 1
  fi
  if ! (cd "$stage" && sha256sum -c SHA256SUMS); then
    rm -rf "$stage"
    return 1
  fi
  if ! find "$stage" -maxdepth 1 -type f -name '*.deb' -print -quit | grep -q .; then
    echo "::error::Release $tag contains no Debian packages." >&2
    rm -rf "$stage"
    return 1
  fi
  if [[ -d "debs/$suite" ]]; then
    mv "debs/$suite" "$backup"
  fi
  if ! mv "$stage" "debs/$suite"; then
    if [[ -d "$backup" ]]; then
      mv "$backup" "debs/$suite" || echo "::error::Could not restore $backup." >&2
    fi
    rm -rf "$stage"
    return 1
  fi
  rm -rf "$backup"
  printf 'release:%s\n' "$tag" > "debs/$suite.run-id.tmp"
  mv "debs/$suite.run-id.tmp" "debs/$suite.run-id"
  echo "Using checksum-verified release $tag for $suite at $fallback_revision."
}

release_fallback_pair() {
  rm -rf debs/wheezy debs/precise debs/wheezy.run-id debs/precise.run-id
  if ! release_fallback wheezy || ! release_fallback precise; then
    rm -rf debs/wheezy debs/precise debs/wheezy.run-id debs/precise.run-id
    return 1
  fi
}

if [[ "${WHEEZY_RUN:-}" == release:* && "${PRECISE_RUN:-}" == release:* ]]; then
  release_fallback_pair
  exit 0
fi

for suite in wheezy precise; do
  workflow="build-$suite.yml"
  workflow_id=$(gh workflow list --all --json id,path \
    --jq ".[] | select(.path == \".github/workflows/$workflow\") | .id" | head -n 1)
  if [[ ! "$workflow_id" =~ ^[0-9]+$ ]]; then
    echo "::error::Could not resolve workflow ID for $workflow." >&2
    exit 1
  fi
  case "$suite" in
    wheezy) run="${WHEEZY_RUN:-}";;
    precise) run="${PRECISE_RUN:-}";;
  esac
  if [[ "$run" == release:* ]]; then
    echo "::error::Release fallback must select Wheezy and Precise as a pair." >&2
    exit 1
  fi
  if [[ ( -n "$sanitizer" || "$allow_missing_sanitizer" == true ) && -z "$run" ]]; then
    run=$(gh run list -R "$repo" --workflow="$workflow_id" --branch main \
      --commit "$revision" --status success --limit 1 --json databaseId --jq '.[0].databaseId // empty')
  fi
  if [[ -z "$run" ]]; then
    if [[ "$allow_release_fallback" == true ]]; then
      release_fallback_pair
      exit 0
    fi
    echo "::error::Missing successful build run for $workflow." >&2
    exit 1
  fi
  if [[ ! "$run" =~ ^[0-9]+$ ]]; then
    echo "::error::Missing or invalid run ID for $workflow." >&2
    exit 1
  fi
  run_metadata=$(gh api "repos/$repo/actions/runs/$run" --jq '[.path, .head_branch, .head_sha, .conclusion] | @tsv')
  if [[ -z "$run_metadata" ]]; then
    echo "::error::GitHub returned no metadata for run $run." >&2
    exit 1
  fi
  IFS=$'\t' read -r run_path run_branch run_revision run_result <<< "$run_metadata"
  if [[ "$run_path" != ".github/workflows/$workflow" || "$run_branch" != main ||
        "$run_revision" != "$revision" || "$run_result" != success ]]; then
    echo "::error::Run $run does not match $workflow on main at $revision." >&2
    exit 1
  fi
  mkdir -p "debs/$suite"
  if gh run download "$run" -R "$repo" -n "$suite-amd64-debs" -D "debs/$suite"; then
    printf '%s\n' "$run" > "debs/$suite.run-id"
    continue
  fi
  if [[ "$allow_release_fallback" == true ]]; then
    release_fallback_pair
    exit 0
  fi
  echo "::error::Could not download the verified artifact for run $run." >&2
  exit 1
done
