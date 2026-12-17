"""Validate the Core and optional Kit revisions for Actions."""

import os
from pathlib import Path
import re
import sys
import tomllib


def main():
    try:
        sha = Path(".github/core-ref").read_text(encoding="utf-8").strip()
    except OSError as exc:
        raise SystemExit(f"Cannot read .github/core-ref: {exc}") from exc
    if re.fullmatch(r"[0-9a-f]{40}", sha) is None:
        raise SystemExit(".github/core-ref must contain one full lowercase commit SHA")
    pins = {"sha": sha}
    if "--with-kit" in sys.argv:
        project = tomllib.loads(Path("pyproject.toml").read_text(encoding="utf-8"))["project"]
        core = f"retrolarium-core @ git+https://github.com/Retrolarium/retrolarium-core@{sha}"
        if core not in project["dependencies"]:
            raise SystemExit("Core pin in pyproject.toml differs from .github/core-ref")
        prefix = "retrolarium-kit @ git+https://github.com/Retrolarium/retrolarium-kit@"
        studio = project["optional-dependencies"]["studio"]
        kit = [value.removeprefix(prefix) for value in studio if value.startswith(prefix)]
        if len(kit) != 1 or re.fullmatch(r"[0-9a-f]{40}", kit[0]) is None:
            raise SystemExit("The studio extra must pin Kit to one full lowercase commit SHA")
        pins["kit"] = kit[0]
    output = os.environ.get("GITHUB_OUTPUT")
    if output:
        with open(output, "a", encoding="utf-8", newline="\n") as stream:
            for name, revision in pins.items():
                stream.write(f"{name}={revision}\n")
    else:
        print(*pins.values(), sep="\n")


if __name__ == "__main__":
    main()
