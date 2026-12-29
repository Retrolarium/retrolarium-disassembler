from __future__ import annotations

import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from helpers import KIT

if not KIT:
    raise unittest.SkipTest("rldisasm preset needs Retrolarium Kit")

from retrolarium_kit.core import game_profiles  # noqa: E402
from retrolarium_kit.studio.project import StudioProjectError  # noqa: E402
from retrolarium_disassembler.preset import create_game_studio_preset  # noqa: E402


def write_profile(root: Path, name: str = "Example") -> Path:
    path = root / "config/game_profile.json"
    path.parent.mkdir(parents=True)
    path.write_text(
        json.dumps(
            {
                "schema": "retrolarium.game-profile",
                "schema_version": 1,
                "profile_version": 1,
                "id": "smb1",
                "name": name,
                "platform": "nes",
                "capabilities": [],
                "resources": [{"id": "tiles", "kind": "tiles", "codec": "raw", "capacity_policy": "fixed"}],
                "revisions": [
                    {"id": "ju", "name": "Test", "size": 3, "sha1": "1" * 40, "sha256": "2" * 64, "container": "ines"}
                ],
            }
        ),
        encoding="utf-8",
    )
    return path


def inspection(game: str = "smb1") -> dict[str, object]:
    names = {
        "smb1": "Super Mario Bros.",
        "pacman": "Pac-Man",
        "castle-excellent": "Castle Excellent / Castlequest",
        "solomons-key": "Solomon's Key",
    }
    revisions = {
        "smb1": "ju",
        "pacman": "j_v1_0",
        "castle-excellent": "castlequest-usa",
        "solomons-key": "europe",
    }
    return {
        "game": game,
        "name": names.get(game, game),
        "profile_version": 1,
        "revision": revisions.get(game, "unknown"),
    }


class StudioPresetTests(unittest.TestCase):
    def setUp(self):
        for registry in (game_profiles._OPENED, game_profiles._PROFILE_FILES):
            scoped = patch.dict(registry, clear=True)
            scoped.start()
            self.addCleanup(scoped.stop)

    def test_creates_solomon_studio_preset(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            rom = root / "solomon.nes"
            rom.write_bytes(b"ROM")
            write_profile(root)

            def disassemble(_rom: Path, staging: Path, _ghidra: Path, **_kwargs: object) -> None:
                self.assertIsNone(_kwargs["build_container"])
                (staging / "manifest.json").write_text("{}", encoding="utf-8")

            def extract(_rom: Path, document: Path, *, resource: str | None = None, custom_profile: Path) -> None:
                self.assertEqual(
                    {
                        "levels.json": "levels",
                        "room-art.json": "room-art",
                        "animations.json": "animations",
                        "audio.json": "audio",
                        "presentation.json": "presentation",
                        "text.json": "text",
                        "graphics.json": "resource-bundle",
                    }[document.name],
                    resource,
                )
                document.parent.mkdir(parents=True, exist_ok=True)
                document.write_text("{}", encoding="utf-8")

            def create(_manifest: Path, project: Path, **_kwargs: object) -> None:
                self.assertEqual(
                    [
                        "levels.json",
                        "room-art.json",
                        "animations.json",
                        "audio.json",
                        "presentation.json",
                        "text.json",
                        "graphics.json",
                    ],
                    [item.name for item in _kwargs["resource_documents"]],
                )
                project.write_text("project", encoding="utf-8")

            with (
                patch("retrolarium_disassembler.preset.inspect_game", return_value=inspection("solomons-key")),
                patch("retrolarium_disassembler.preset.disassemble_nes", side_effect=disassemble),
                patch("retrolarium_disassembler.preset.extract_game", side_effect=extract),
                patch("retrolarium_disassembler.preset.create_studio_project", side_effect=create),
                patch(
                    "retrolarium_disassembler.preset.validate_studio_project",
                    return_value={
                        "enabled_tabs": [
                            "rooms",
                            "mirrors",
                            "special",
                            "room-art",
                            "animations",
                            "audio",
                            "screens",
                            "demo",
                            "graphics",
                            "palettes",
                            "code",
                        ]
                    },
                ),
                patch("retrolarium_disassembler.preset.load_studio_project", return_value={"workspace": {"tabs": []}}),
            ):
                result = create_game_studio_preset(
                    rom,
                    root / "studio",
                    ghidra_home=root / "ghidra",
                    build=False,
                    build_container="unused",
                )
            self.assertEqual("solomons-key", result["game"])
            self.assertEqual(
                [
                    "rooms",
                    "mirrors",
                    "special",
                    "room-art",
                    "animations",
                    "audio",
                    "screens",
                    "demo",
                    "graphics",
                    "palettes",
                    "code",
                ],
                result["enabled_tabs"],
            )
            self.assertTrue(Path(result["project_file"]).is_file())

    def test_creates_builds_and_atomically_publishes_ready_preset(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            rom = root / "game.nes"
            rom.write_bytes(b"ROM")
            write_profile(root)
            output = root / "studio"

            def disassemble(_rom: Path, staging: Path, _ghidra: Path, **_kwargs: object) -> None:
                (staging / "manifest.json").write_text("{}", encoding="utf-8")

            def extract(_rom: Path, document: Path, **_kwargs: object) -> None:
                document.parent.mkdir(parents=True, exist_ok=True)
                document.write_text("{}", encoding="utf-8")

            def create(_manifest: Path, project: Path, **_kwargs: object) -> None:
                project.write_text("project", encoding="utf-8")

            verified = {
                "status": "current",
                "artifact": {"path": "build/smb1-ju-edited.nes"},
            }
            with (
                patch("retrolarium_disassembler.preset.inspect_game", return_value=inspection()),
                patch("retrolarium_disassembler.preset.disassemble_nes", side_effect=disassemble),
                patch("retrolarium_disassembler.preset.extract_game", side_effect=extract),
                patch("retrolarium_disassembler.preset.create_studio_project", side_effect=create) as create_mock,
                patch(
                    "retrolarium_disassembler.preset.validate_studio_project",
                    return_value={"enabled_tabs": ["world", "levels", "code"]},
                ),
                patch(
                    "retrolarium_disassembler.preset.build_studio_project", return_value={"status": "built"}
                ) as build_mock,
                patch("retrolarium_disassembler.preset.verify_studio_project", return_value=verified) as verify_mock,
                patch("retrolarium_disassembler.preset.load_studio_project", return_value={"workspace": {"tabs": []}}),
            ):
                chosen = write_profile(root / "selected", "Explicit")
                result = create_game_studio_preset(
                    rom, output, ghidra_home=root / "ghidra", repository=root / "selected"
                )

            project = output / "smb1-ju.rlj"
            self.assertEqual(chosen.read_bytes(), (output / "config/game_profile.json").read_bytes())
            with patch.dict(game_profiles._OPENED, clear=True):
                self.assertTrue(game_profiles.discover_profiles(project))
                self.assertEqual("Explicit", game_profiles.game_profiles().get("smb1").name)
            self.assertTrue(project.is_file())
            self.assertEqual("ready", result["status"])
            self.assertEqual(str(project.resolve()), result["project_file"])
            self.assertEqual(["world", "levels", "code"], result["enabled_tabs"])
            self.assertTrue(result["built"])
            self.assertEqual(1, create_mock.call_count)
            self.assertEqual(1, build_mock.call_count)
            self.assertEqual(2, verify_mock.call_count)
            self.assertEqual([], list(root.glob(".studio.rlj-stage-*")))

    def test_creates_castle_excellent_studio_preset(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            rom = root / "castle-excellent.nes"
            rom.write_bytes(b"ROM")
            write_profile(root)
            output = root / "studio"

            def disassemble(_rom: Path, staging: Path, _ghidra: Path, **_kwargs: object) -> None:
                (staging / "manifest.json").write_text("{}", encoding="utf-8")

            extracted: list[tuple[str, str | None]] = []

            def extract(_rom: Path, document: Path, *, resource: str | None = None, custom_profile: Path) -> None:
                document.parent.mkdir(parents=True, exist_ok=True)
                document.write_text("{}", encoding="utf-8")
                extracted.append((document.name, resource))

            def create(_manifest: Path, project: Path, **_kwargs: object) -> None:
                project.write_text("project", encoding="utf-8")

            verified = {
                "status": "current",
                "artifact": {"path": "build/castle-excellent-edited.nes"},
            }
            with (
                patch("retrolarium_disassembler.preset.inspect_game", return_value=inspection("castle-excellent")),
                patch("retrolarium_disassembler.preset.disassemble_nes", side_effect=disassemble),
                patch("retrolarium_disassembler.preset.extract_game", side_effect=extract),
                patch("retrolarium_disassembler.preset.create_studio_project", side_effect=create) as create_mock,
                patch(
                    "retrolarium_disassembler.preset.validate_studio_project",
                    return_value={"enabled_tabs": ["rooms", "graphics", "palettes", "code"]},
                ),
                patch(
                    "retrolarium_disassembler.preset.build_studio_project", return_value={"status": "built"}
                ) as build_mock,
                patch("retrolarium_disassembler.preset.verify_studio_project", return_value=verified) as verify_mock,
                patch("retrolarium_disassembler.preset.load_studio_project", return_value={"workspace": {"tabs": []}}),
            ):
                result = create_game_studio_preset(rom, output, ghidra_home=root / "ghidra")

            project = output / "castle-excellent-castlequest-usa.rlj"
            self.assertTrue(project.is_file())
            self.assertEqual("castle-excellent", result["game"])
            self.assertEqual("castlequest-usa", result["revision"])
            self.assertEqual(
                ["rooms", "graphics", "palettes", "code"],
                result["enabled_tabs"],
            )
            self.assertEqual(
                [
                    ("levels.json", "levels"),
                    ("graphics.json", "resource-bundle"),
                    ("demo.json", "title-demo"),
                    ("screens.json", "screens"),
                ],
                extracted,
            )
            resource_documents = create_mock.call_args.kwargs["resource_documents"]
            self.assertEqual(
                ["levels.json", "graphics.json", "demo.json", "screens.json"],
                [path.name for path in resource_documents],
            )
            self.assertTrue(result["built"])
            self.assertEqual(1, build_mock.call_count)
            self.assertEqual(2, verify_mock.call_count)

    def test_imports_validated_legacy_castle_excellent_levels_without_reextracting(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            rom = root / "castle-excellent.nes"
            rom.write_bytes(b"ROM")
            write_profile(root)
            legacy = root / "old-levels.json"
            legacy.write_text(
                '{"schema": "retrolarium.castle-excellent-levels", "legacy": "edited rooms"}\n',
                encoding="utf-8",
            )
            output = root / "studio"

            def disassemble(_rom: Path, staging: Path, _ghidra: Path, **_kwargs: object) -> None:
                (staging / "manifest.json").write_text("{}", encoding="utf-8")

            def extract(_rom: Path, document: Path, *, resource: str | None = None, custom_profile: Path) -> None:
                self.assertEqual(
                    {"graphics.json": "resource-bundle", "demo.json": "title-demo", "screens.json": "screens"}[
                        document.name
                    ],
                    resource,
                )
                document.parent.mkdir(parents=True, exist_ok=True)
                document.write_text("{}", encoding="utf-8")

            def create(_manifest: Path, project: Path, **_kwargs: object) -> None:
                project.write_text("project", encoding="utf-8")

            with (
                patch("retrolarium_disassembler.preset.inspect_game", return_value=inspection("castle-excellent")),
                patch("retrolarium_disassembler.preset.validate_game", return_value={"status": "valid"}) as validate,
                patch("retrolarium_disassembler.preset.disassemble_nes", side_effect=disassemble),
                patch("retrolarium_disassembler.preset.extract_game", side_effect=extract) as extract_mock,
                patch("retrolarium_disassembler.preset.create_studio_project", side_effect=create),
                patch(
                    "retrolarium_disassembler.preset.validate_studio_project",
                    return_value={"enabled_tabs": ["rooms", "code"]},
                ),
                patch("retrolarium_disassembler.preset.load_studio_project", return_value={"workspace": {"tabs": []}}),
            ):
                result = create_game_studio_preset(
                    rom,
                    output,
                    ghidra_home=root / "ghidra",
                    build=False,
                    legacy_castle_excellent_levels=legacy,
                )
            validate.assert_called_once_with(
                rom.resolve(), legacy.resolve(), custom_profile=root.resolve() / "config/game_profile.json"
            )
            self.assertEqual(3, extract_mock.call_count)
            self.assertEqual(legacy.read_bytes(), (output / "documents/levels.json").read_bytes())
            self.assertEqual("ready", result["status"])

            with patch("retrolarium_disassembler.preset.inspect_game", return_value=inspection("pacman")):
                with self.assertRaisesRegex(StudioProjectError, "only be imported"):
                    create_game_studio_preset(
                        rom,
                        root / "wrong",
                        ghidra_home=root / "ghidra",
                        build=False,
                        legacy_castle_excellent_levels=legacy,
                    )
            self.assertFalse((root / "wrong").exists())

    def test_failure_removes_staging_without_publishing_output(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            rom = root / "game.nes"
            rom.write_bytes(b"ROM")
            write_profile(root)
            output = root / "studio"

            def fail(_rom: Path, staging: Path, _ghidra: Path, **_kwargs: object) -> None:
                (staging / "partial.txt").write_text("partial", encoding="utf-8")
                raise OSError("analysis failed")

            with (
                patch("retrolarium_disassembler.preset.inspect_game", return_value=inspection("pacman")),
                patch("retrolarium_disassembler.preset.disassemble_nes", side_effect=fail),
            ):
                with self.assertRaisesRegex(OSError, "analysis failed"):
                    create_game_studio_preset(rom, output, ghidra_home=root / "ghidra")

            self.assertFalse(output.exists())
            self.assertEqual([], list(root.glob(".studio.rlj-stage-*")))

    def test_relocation_validation_failure_retracts_published_directory(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            rom = root / "game.nes"
            rom.write_bytes(b"ROM")
            write_profile(root)
            output = root / "studio"

            def disassemble(_rom: Path, staging: Path, _ghidra: Path, **_kwargs: object) -> None:
                (staging / "manifest.json").write_text("{}", encoding="utf-8")

            def extract(_rom: Path, document: Path, **_kwargs: object) -> None:
                document.parent.mkdir(parents=True, exist_ok=True)
                document.write_text("{}", encoding="utf-8")

            def create(_manifest: Path, project: Path, **_kwargs: object) -> None:
                project.write_text("project", encoding="utf-8")

            with (
                patch("retrolarium_disassembler.preset.inspect_game", return_value=inspection()),
                patch("retrolarium_disassembler.preset.disassemble_nes", side_effect=disassemble),
                patch("retrolarium_disassembler.preset.extract_game", side_effect=extract),
                patch("retrolarium_disassembler.preset.create_studio_project", side_effect=create),
                patch(
                    "retrolarium_disassembler.preset.validate_studio_project", return_value={"enabled_tabs": ["world"]}
                ),
                patch(
                    "retrolarium_disassembler.preset.load_studio_project",
                    side_effect=StudioProjectError("relocation failed"),
                ),
            ):
                with self.assertRaisesRegex(StudioProjectError, "relocation failed"):
                    create_game_studio_preset(rom, output, ghidra_home=root / "ghidra", build=False)

            self.assertFalse(output.exists())
            self.assertEqual([], list(root.glob(".studio.rlj-stage-*")))

    def test_rejects_unsupported_game_and_existing_output(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            rom = root / "game.nes"
            rom.write_bytes(b"ROM")
            write_profile(root)
            existing = root / "existing"
            existing.mkdir()
            with self.assertRaisesRegex(StudioProjectError, "already exists"):
                create_game_studio_preset(rom, existing, ghidra_home=root / "ghidra")

            with patch("retrolarium_disassembler.preset.inspect_game", return_value=inspection("honkeypong")):
                with self.assertRaisesRegex(StudioProjectError, "limited"):
                    create_game_studio_preset(rom, root / "new", ghidra_home=root / "ghidra")


if __name__ == "__main__":
    unittest.main()
