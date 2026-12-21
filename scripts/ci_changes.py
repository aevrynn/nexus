"""Select CI jobs for isolated client changes. Unknown inputs run the full suite."""

import os
import re
import subprocess

JOBS = {"web", "android", "windows", "apple", "linux", "core", "quality"}


def select(paths):
    jobs = set()
    for path in paths:
        if path.startswith(("docs/", ".agents/")) or path in {"README.md", "LICENSE", "CONTRIBUTING.md"}:
            continue
        if path.startswith("android/"):
            jobs.add("android")
        elif path.startswith("apple/"):
            jobs.add("apple")
        elif path.startswith("desktop/"):
            jobs.update(("windows", "linux"))
        elif path.startswith("packaging/"):
            jobs.add("linux")
        elif path.startswith("web/"):
            jobs.add("web")
        elif path.startswith("src/app/control_api/embedded_assets/") or path == "src/app/control_api/embedded_dashboard_assets.inc":
            jobs.update(("web", "linux", "windows", "apple", "core"))
        else:
            return JOBS
    return jobs


def changed(base):
    if not re.fullmatch("[0-9a-f]{40}", base) or base == "0" * 40:
        return JOBS
    # Include both sides of a move. HEAD is the merge result on pull requests.
    result = subprocess.run(["git", "diff", "--no-renames", "--name-only", "-z", base, "HEAD", "--"],
                            stdout=subprocess.PIPE, check=False)
    if result.returncode or not result.stdout:
        return JOBS
    return select(os.fsdecode(result.stdout).rstrip("\0").split("\0"))


if __name__ == "__main__":
    selected = changed(os.environ.get("BASE_SHA", ""))
    for job in sorted(JOBS):
        print(f"{job}={str(job in selected).lower()}")
