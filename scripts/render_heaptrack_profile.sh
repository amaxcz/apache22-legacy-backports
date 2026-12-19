#!/usr/bin/env bash
set -euo pipefail

if [ "$#" -ne 1 ]; then
  echo "Usage: $0 HEAPTRACK_PROFILE" >&2
  exit 2
fi

profile=$1
[ -s "$profile" ] || { echo "Heaptrack profile is missing or empty: $profile" >&2; exit 1; }

read_header() {
  case "$1" in
    *.zst) zstd -dc -- "$1" | sed -n '1p' ;;
    *.gz) gzip -dc -- "$1" | sed -n '1p' ;;
    *) sed -n '1p' "$1" ;;
  esac
}

header=$(read_header "$profile")
case "$profile" in
  *.raw.zst|*.raw.gz|*.raw) ;;
  *)
    case "$header" in
      x\ *|m\ *)
        case "$profile" in
          *.zst) raw_profile="${profile%.zst}.raw.zst" ;;
          *.gz) raw_profile="${profile%.gz}.raw.gz" ;;
          *) raw_profile="${profile}.raw" ;;
        esac
        mv -- "$profile" "$raw_profile"
        heaptrack --interpret "$raw_profile" >&2
        case "$raw_profile" in
          *.raw.zst) profile_base=${raw_profile%.raw.zst} ;;
          *.raw.gz) profile_base=${raw_profile%.raw.gz} ;;
          *.raw) profile_base=${raw_profile%.raw} ;;
        esac
        if [ -s "${profile_base}.zst" ]; then
          profile="${profile_base}.zst"
        elif [ -s "${profile_base}.gz" ]; then
          profile="${profile_base}.gz"
        else
          echo "Heaptrack interpretation produced no compressed profile for: $raw_profile" >&2
          exit 1
        fi
        [ -s "$profile" ] || { echo "Heaptrack interpretation produced no profile: $profile" >&2; exit 1; }
        header=$(read_header "$profile")
        case "$header" in
          x\ *|m\ *) echo "Heaptrack profile is still raw after interpretation: $profile" >&2; exit 1 ;;
        esac
        ;;
    esac
    ;;
esac

# Retain the full leaked-stack export alongside the human-readable summary.
heaptrack_print --print-leaks=1 \
  --print-flamegraph "$profile.leaks.folded" \
  --flamegraph-cost-type leaked "$profile" > "$profile.txt"

echo "$profile"
