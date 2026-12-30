"""Extract a Sega CD CHD into CUE/BIN tracks, a Mode 1 ISO, and disc files."""

from __future__ import annotations

import argparse
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile


SYNC = b"\0" + b"\xff" * 10 + b"\0"


def mode1_raw_to_iso(track: Path, output: Path) -> int:
    """Copy 2048 user bytes from each validated 2352-byte Mode 1 sector."""
    sectors = 0
    with track.open("rb") as source, output.open("wb") as target:
        while sector := source.read(2352):
            if len(sector) != 2352 or sector[:12] != SYNC or sector[15] != 1:
                raise ValueError(f"invalid Mode 1 sector {sectors} in {track}")
            target.write(sector[16:2064])
            sectors += 1
    if not sectors:
        raise ValueError("data track is empty")
    return sectors


def data_track_from_cue(cue: Path) -> Path:
    selected: Path | None = None
    for line in cue.read_text(encoding="utf-8", errors="replace").splitlines():
        match = re.match(r'^FILE\s+"([^"]+)"\s+BINARY', line.strip(), re.I)
        if match:
            selected = cue.parent / Path(match[1]).name
        if re.match(r"^TRACK\s+01\s+MODE1/2352$", line.strip(), re.I):
            if selected is None or not selected.is_file():
                raise ValueError("CUE data track file is missing")
            return selected
    raise ValueError("CUE has no first MODE1/2352 track")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("chd", type=Path)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--chdman", type=Path, help="path to MAME chdman.exe")
    parser.add_argument("--sevenzip", type=Path, help="path to 7z.exe")
    parser.add_argument("--force", action="store_true", help="replace a previous extraction")
    args = parser.parse_args()
    chd = args.chd.resolve()
    if not chd.is_file():
        parser.error(f"CHD not found: {chd}")
    chdman = args.chdman or Path(shutil.which("chdman") or "")
    if not chdman.is_file():
        parser.error("chdman not found; pass --chdman")
    sevenzip = args.sevenzip or Path(shutil.which("7z") or r"C:\Program Files\7-Zip\7z.exe")
    if not sevenzip.is_file():
        parser.error("7z not found; pass --sevenzip")
    output = args.output.resolve()
    if output == output.parent or chd.is_relative_to(output):
        parser.error("output must be a separate extraction directory")
    if output.exists():
        entries = list(output.iterdir())
        if entries and not args.force:
            parser.error(f"extraction already exists in {output}; use --force to replace it")
        if any(
            path.name not in {"disc.cue", "disc.iso", "disc-files"}
            and not re.fullmatch(r"disc-track\d+\.bin", path.name)
            for path in entries
        ):
            parser.error("output contains files outside the extraction; choose a separate directory")
    output.parent.mkdir(parents=True, exist_ok=True)
    subprocess.run([str(chdman.resolve()), "verify", "-i", str(chd)], check=True)
    with tempfile.TemporaryDirectory(prefix=".disc-extract-", dir=output.parent) as temporary:
        root = Path(temporary).resolve()
        staging = root / "new"
        staging.mkdir()
        cue, iso = staging / "disc.cue", staging / "disc.iso"
        subprocess.run(
            [
                str(chdman.resolve()),
                "extractcd",
                "-i",
                str(chd),
                "-o",
                str(cue),
                "-ob",
                str(staging / "disc-track%t.bin"),
                "-sb",
            ],
            check=True,
        )
        sectors = mode1_raw_to_iso(data_track_from_cue(cue), iso)
        files = staging / "disc-files"
        files.mkdir()
        subprocess.run([str(sevenzip.resolve()), "x", "-y", f"-o{files}", str(iso)], check=True)
        count = len(list(files.rglob("*")))
        backup = None
        if output.exists():
            backup = Path(tempfile.mkdtemp(prefix=".disc-previous-", dir=output.parent)).resolve()
            backup.rmdir()
            os.replace(output, backup)
        try:
            os.replace(staging, output)
        except OSError as failure:
            if backup is not None:
                try:
                    os.replace(backup, output)
                except OSError as restore:
                    failure.add_note(f"previous extraction retained at {backup}; restore failed: {restore}")
            raise
        if backup is not None:
            # Verify the exact absolute temporary path before recursive cleanup.
            if backup.parent != output.parent or backup == output:
                raise ValueError(f"unexpected backup path: {backup}")
            shutil.rmtree(backup)
    print(f"Extracted {sectors} data sectors and {count} disc entries to {output}")


if __name__ == "__main__":
    main()
