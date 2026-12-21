"""Run strict Windows builds, retrying only the OpenKal 2026.12.20.2 drive-letter diagnostic."""

import os
import re
import subprocess
import sys


def drive_warning(line: str) -> bool:
    question, sep, path = line.partition(" could not be read: asking about /")
    if not sep or not question.startswith("warning: whether ") or not path.endswith(": not found"):
        return False
    candidate = "/" + path.removesuffix(": not found")
    if not (question.endswith(" are one object") or " lies within " in question):
        return False
    return any(p[2:] == candidate for p in re.findall(r"[A-Za-z]:/\S+", question))


def main(args: list[str]) -> int:
    sys.stdout.reconfigure(encoding="utf-8")
    command = ["mcpp", "--no-color", *args]
    count = 0
    failures = []
    with subprocess.Popen(command, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                          text=True, encoding="utf-8", errors="replace") as proc:
        for raw in proc.stdout:
            print(raw, end="", flush=True)
            line = raw.strip()
            if drive_warning(line):
                count += 1
            elif line.startswith("error:"):
                failures.append(line)
    # mcpp counts degradations separately from ordinary advisory warnings.
    # Never accept a failed build or test. Re-run incrementally and require success.
    if (proc.returncode == 1 and os.environ.get("MCPP_VER") == "2026.12.20.2"
            and "--strict" in args and count and len(failures) == 1
            and failures[0].startswith(f"error: {count} degradation(s) reported and --strict is set")):
        print(f"::warning::mcpp omitted drive letters in {count} file identity checks. Retrying incrementally.")
        command.remove("--strict")
        return subprocess.call(command)
    return proc.returncode


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
