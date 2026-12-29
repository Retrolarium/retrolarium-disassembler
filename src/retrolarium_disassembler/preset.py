"""Transactional creation of a ready-to-open Studio workspace from a game ROM.

The one place the disassembler meets Retrolarium Kit: the ROM is disassembled
here, then the kit extracts the game's resources and makes the Studio project.
Only `rldisasm preset` imports this module, so the rest of the disassembler
works without the kit installed.
"""

from __future__ import annotations

from functools import partial
import importlib.util
import json
import os
from pathlib import Path
import re
import shutil
import sys
import tempfile
from typing import Any

from retrolarium_disassembler import AnalysisError
from retrolarium_disassembler.nes.pipeline import disassemble_nes


def _find_kit() -> None:
    # An installed kit is used as is; a source checkout finds it beside the
    # disassembler (monorepo or repositories cloned side by side).
    if importlib.util.find_spec("retrolarium_kit") is not None:
        return
    here = Path(__file__).resolve()
    for root in (here.parents[3], here.parents[3].parent):
        candidate = root / "retrolarium-kit" / "src"
        if (candidate / "retrolarium_kit").is_dir():
            sys.path.append(str(candidate))
            return
    raise AnalysisError(
        'rldisasm preset needs Retrolarium Kit. From the Disassembler checkout, run python -m pip install ".[studio]"'
    )


_find_kit()

from retrolarium_kit.core.game_profiles import PROFILE_PATH, repository_profile  # noqa: E402
from retrolarium_kit.games.catalog import extract_game, inspect_game, validate_game  # noqa: E402
from retrolarium_kit.studio.create import create_studio_project  # noqa: E402
from retrolarium_kit.studio.project import (  # noqa: E402
    StudioProjectError,
    build_studio_project,
    load_studio_project,
    validate_studio_project,
    verify_studio_project,
)


SUPPORTED_PRESETS = frozenset({"castle-excellent", "doraemon", "pacman", "smb1", "solomons-key"})


def _project_id(game: str, revision: str) -> str:
    value = re.sub(r"[^a-z0-9.-]+", "-", f"{game}-{revision}".lower()).strip("-")
    if not value:
        raise StudioProjectError("recognized game did not produce a project identifier")
    return value


def create_game_studio_preset(
    rom: Path,
    output_directory: Path,
    *,
    ghidra_home: Path,
    build: bool = True,
    build_container: str | None = None,
    toolchain_cache: Path | None = None,
    legacy_castle_excellent_levels: Path | None = None,
    repository: Path | None = None,
) -> dict[str, Any]:
    """Create a complete supported-game Studio without publishing partial output.
    The game's profile, which recognizes the ROM, comes from its game
    repository: `repository`, or the one the ROM lies in."""

    rom = rom.resolve()
    if not rom.is_file():
        raise StudioProjectError(f"source game image does not exist: {rom}")
    output = output_directory.resolve()
    if output.exists():
        raise StudioProjectError(f"Studio output directory already exists; choose a new directory: {output}")
    if repository is None:
        repository = next((base for base in rom.parents if (base / PROFILE_PATH).is_file()), None)
        if repository is None:
            raise StudioProjectError("No game profile near the ROM. Specify --repository.")
    repository = repository.resolve()
    if repository_profile(repository) is None:
        raise StudioProjectError(f"{repository} keeps no game profile (config/game_profile.json)")
    profile = repository / PROFILE_PATH
    output.parent.mkdir(parents=True, exist_ok=True)

    inspection = inspect_game(rom, custom_profile=profile)
    game = str(inspection["game"])
    if game not in SUPPORTED_PRESETS:
        raise StudioProjectError(
            "ready Studio presets are currently limited to Castle Excellent / "
            "Castlequest, Doraemon, Pac-Man, Super Mario Bros. 1, and Solomon's Key"
        )
    revision = str(inspection["revision"])
    if legacy_castle_excellent_levels is not None:
        if game != "castle-excellent":
            raise StudioProjectError(
                "legacy Castle Excellent levels can only be imported into a Castle Excellent Studio"
            )
        legacy_castle_excellent_levels = legacy_castle_excellent_levels.resolve()
        if not legacy_castle_excellent_levels.is_file():
            raise StudioProjectError(
                f"legacy Castle Excellent levels document does not exist: {legacy_castle_excellent_levels}"
            )
        try:
            legacy_identity = json.loads(legacy_castle_excellent_levels.read_text(encoding="utf-8"))
        except (OSError, UnicodeError, json.JSONDecodeError) as exc:
            raise StudioProjectError(f"cannot read legacy Castle Excellent levels document: {exc}") from exc
        if (
            not isinstance(legacy_identity, dict)
            or legacy_identity.get("schema") != "retrolarium.castle-excellent-levels"
        ):
            raise StudioProjectError(
                "legacy Castle Excellent levels document must use retrolarium.castle-excellent-levels"
            )
        validation = validate_game(rom, legacy_castle_excellent_levels, custom_profile=profile)
        if validation["status"] != "valid":
            raise StudioProjectError("legacy Castle Excellent levels document is not valid")
    profile_version = int(inspection["profile_version"])
    identifier = _project_id(game, revision)
    project_name = f"{inspection['name']} ({revision})"
    project_filename = f"{identifier}.rlj"

    staging = Path(tempfile.mkdtemp(prefix=f".{output.name}.rlj-stage-", dir=output.parent))
    published = False
    try:
        # A separate Kit process discovers the profile from the published project.
        local_profile = staging / PROFILE_PATH
        local_profile.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(profile, local_profile)
        extract = partial(extract_game, custom_profile=local_profile)
        disassemble_nes(
            rom,
            staging,
            ghidra_home.resolve(),
            build_container=build_container if build else None,
        )
        if game == "castle-excellent":
            resource_documents = (
                staging / "documents" / "levels.json",
                staging / "documents" / "graphics.json",
            )
            if legacy_castle_excellent_levels is None:
                extract(rom, resource_documents[0], resource="levels")
            else:
                resource_documents[0].parent.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(legacy_castle_excellent_levels, resource_documents[0])
            extract(rom, resource_documents[1], resource="resource-bundle")
            resource_documents += (staging / "documents" / "demo.json", staging / "documents" / "screens.json")
            extract(rom, resource_documents[2], resource="title-demo")
            extract(rom, resource_documents[3], resource="screens")
        elif game == "solomons-key":
            resource_documents = (
                staging / "documents" / "levels.json",
                staging / "documents" / "room-art.json",
                staging / "documents" / "animations.json",
                staging / "documents" / "audio.json",
                staging / "documents" / "presentation.json",
                staging / "documents" / "text.json",
                staging / "documents" / "graphics.json",
            )
            extract(rom, resource_documents[0], resource="levels")
            extract(rom, resource_documents[1], resource="room-art")
            extract(rom, resource_documents[2], resource="animations")
            extract(rom, resource_documents[3], resource="audio")
            extract(rom, resource_documents[4], resource="presentation")
            extract(rom, resource_documents[5], resource="text")
            extract(rom, resource_documents[6], resource="resource-bundle")
        elif game == "smb1" and revision == "ju":
            resource_documents = (
                staging / "documents" / "resources.json",
                staging / "documents" / "demo.json",
            )
            extract(rom, resource_documents[0])
            extract(rom, resource_documents[1], resource="demo")
        elif game == "doraemon":
            resource_documents = (
                staging / "documents" / "resources.json",
                staging / "documents" / "text.json",
                staging / "documents" / "music.json",
                staging / "documents" / "demo.json",
            )
            extract(rom, resource_documents[0])
            extract(rom, resource_documents[1], resource="text")
            extract(rom, resource_documents[2], resource="music")
            extract(rom, resource_documents[3], resource="demo")
        elif game == "pacman":
            resource_documents = (
                staging / "documents" / "resources.json",
                staging / "documents" / "demo.json",
            )
            extract(rom, resource_documents[0])
            extract(rom, resource_documents[1], resource="attract-demo")
        else:
            resource_documents = (staging / "documents" / "resources.json",)
            extract(rom, resource_documents[0])
        staged_project = staging / project_filename
        create_studio_project(
            staging / "manifest.json",
            staged_project,
            project_id=identifier,
            name=project_name,
            profile=f"{game}.v{profile_version}",
            source_mode="binary-profile",
            resource_documents=resource_documents,
        )
        validation = validate_studio_project(staged_project)
        build_result: dict[str, Any] | None = None
        verification: dict[str, Any] | None = None
        if build:
            build_result = build_studio_project(
                staged_project,
                container=build_container,
                toolchain_cache=toolchain_cache,
            )
            verification = verify_studio_project(staged_project)
            if verification["status"] != "current":
                raise StudioProjectError("new Studio preset did not verify current")

        os.replace(staging, output)
        final_project = output / project_filename
        try:
            final_inspection = load_studio_project(final_project)
            if build:
                verification = verify_studio_project(final_project)
                if verification["status"] != "current":
                    raise StudioProjectError("relocated Studio preset did not verify current")
        except Exception:
            os.replace(output, staging)
            raise
        published = True
        return {
            "schema": "retrolarium.studio-preset-result",
            "schema_version": 1,
            "status": "ready",
            "game": game,
            "revision": revision,
            "project_file": str(final_project),
            "enabled_tabs": validation["enabled_tabs"],
            "built": build_result is not None,
            "artifact": None if verification is None else verification["artifact"],
            "workspace": final_inspection["workspace"],
        }
    finally:
        if not published:
            shutil.rmtree(staging, ignore_errors=True)
