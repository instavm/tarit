"""Defer unaffected Rust workspaces to the merge queue on main-bound PRs."""

import os
import subprocess


def deferred(paths: list[bytes], queue: str) -> set[str]:
    if queue != "on" or not paths:
        return set()

    workspaces = {"orch", "vmm"}
    for path in paths:
        if path.startswith(b"orch/"):
            workspaces.discard("orch")
        elif path.startswith(b"vmm/"):
            workspaces.discard("vmm")
        elif path.startswith((b"sdk/", b"docs/", b"site/")) or path in (
            b"README.md",
            b"CHANGELOG.md",
            b"CONTRIBUTING.md",
            b"SECURITY.md",
        ):
            continue
        else:
            # Both workspaces use proto. Build inputs, CI and unknown paths
            # also get full checks, including any new top-level directories.
            return set()
    return workspaces


def main() -> None:
    # The first parent of GitHub's synthetic PR merge is the exact base tested.
    # Include both sides of renames, with NUL delimiters for arbitrary filenames.
    changed = subprocess.check_output(
        ["git", "diff", "--no-renames", "--name-only", "-z", "HEAD^1", "HEAD", "--"]
    )
    paths = changed.split(b"\0")[:-1]
    queue = os.environ.get("QUEUE", "unknown")
    later = deferred(paths, queue)
    print(f"Merge queue: {queue}. Workspaces deferred: {sorted(later)}")
    with open(os.environ["GITHUB_OUTPUT"], "a") as output:
        for workspace in sorted(later):
            print(f"{workspace}=defer", file=output)


if __name__ == "__main__":
    main()
