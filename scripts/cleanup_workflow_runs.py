#!/usr/bin/env python3
"""Manually prune GitHub Actions history, keeping one latest success per workflow.

Dry-run is the default. Pass --apply to review and confirm deletions.
In-progress runs are always retained. If a workflow has no successful run,
its newest completed run is retained so failures remain diagnosable.
"""

import argparse
import subprocess
import sys
from collections import defaultdict


def gh(*args):
    result = subprocess.run(
        ["gh", *args], check=True, text=True, stdout=subprocess.PIPE
    )
    return result.stdout


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--apply",
        action="store_true",
        help="delete listed completed runs after explicit confirmation",
    )
    parser.add_argument(
        "--repo",
        help="GitHub OWNER/REPO (default: repository detected by gh)",
    )
    args = parser.parse_args()

    try:
        repo = args.repo or gh("repo", "view", "--json", "nameWithOwner", "-q", ".nameWithOwner").strip()
        # --paginate fetches the complete run history, not only the newest page.
        output = gh(
            "api",
            "--paginate",
            "--jq",
            '.workflow_runs[] | [.id, .name, .status, (.conclusion // ""), .created_at, .html_url] | @tsv',
            f"repos/{repo}/actions/runs?per_page=100",
        )
    except (subprocess.CalledProcessError, FileNotFoundError) as exc:
        print(f"ERROR: could not read Actions history: {exc}", file=sys.stderr)
        return 2

    runs = []
    for line in output.splitlines():
        fields = line.split("\t")
        if len(fields) != 6:
            print(f"ERROR: unexpected GitHub API row: {line!r}", file=sys.stderr)
            return 2
        run_id, workflow, status, conclusion, created_at, url = fields
        runs.append(
            {
                "id": run_id,
                "workflow": workflow or "(unnamed workflow)",
                "status": status,
                "conclusion": conclusion,
                "created_at": created_at,
                "url": url,
            }
        )

    completed = defaultdict(list)
    for run in runs:
        if run["status"] == "completed":
            completed[run["workflow"]].append(run)

    keep_ids = set()
    for workflow, workflow_runs in completed.items():
        successful = [run for run in workflow_runs if run["conclusion"] == "success"]
        candidates = successful or workflow_runs
        newest = max(candidates, key=lambda run: (run["created_at"], int(run["id"])))
        keep_ids.add(newest["id"])

    deletions = [
        run
        for run in runs
        if run["status"] == "completed" and run["id"] not in keep_ids
    ]
    kept = [run for run in runs if run["id"] in keep_ids]
    active = [run for run in runs if run["status"] != "completed"]

    print(f"Repository: {repo}")
    print(f"Completed runs found: {sum(map(len, completed.values()))}")
    print(f"Latest successful run kept per workflow: {len(kept)}")
    print(f"Non-completed runs left untouched: {len(active)}")
    for run in sorted(kept, key=lambda item: (item["workflow"], item["created_at"])):
        note = "latest success" if run["conclusion"] == "success" else "no successful run; latest retained"
        print(f"KEEP  {run['workflow']}  {run['id']}  {note}  {run['url']}")

    if not deletions:
        print("Nothing to delete.")
        return 0

    print("\nCompleted runs marked for deletion:")
    for run in sorted(deletions, key=lambda item: (item["workflow"], item["created_at"])):
        print(f"DELETE  {run['workflow']}  {run['id']}  {run['conclusion']}  {run['url']}")

    if not args.apply:
        print("\nDry run only. Re-run with --apply to delete these runs.")
        return 0

    try:
        confirmation = input("Type DELETE to confirm removal of these completed runs: ")
    except EOFError:
        confirmation = ""
    if confirmation != "DELETE":
        print("Cancelled; no runs were deleted.")
        return 1

    failed = []
    for run in deletions:
        try:
            gh("run", "delete", run["id"], "--repo", repo)
            print(f"Deleted {run['id']} ({run['workflow']})")
        except subprocess.CalledProcessError as exc:
            failed.append(run)
            print(f"ERROR: failed to delete run {run['id']}: {exc}", file=sys.stderr)

    if failed:
        print(f"Deletion incomplete: {len(failed)} run(s) failed.", file=sys.stderr)
        return 2
    print(f"Deleted {len(deletions)} completed run(s).")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
