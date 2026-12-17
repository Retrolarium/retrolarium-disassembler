"""The CLI's guard of the output folder: the input ROM and edited sources."""

from __future__ import annotations

import os
import sys
from pathlib import Path
import tempfile
import time
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from retrolarium_disassembler.cli import RUN_MARKER, OutputError, guard_output, guarded_output


class PresetCommandTests(unittest.TestCase):
    def test_missing_kit_has_an_install_hint(self) -> None:
        from contextlib import redirect_stderr
        import io
        from unittest.mock import patch
        from retrolarium_disassembler.cli import main

        stderr = io.StringIO()
        with (
            patch.dict(sys.modules),
            patch("importlib.util.find_spec", return_value=None),
            patch.object(Path, "is_dir", return_value=False),
            redirect_stderr(stderr),
        ):
            sys.modules.pop("retrolarium_disassembler.preset", None)
            self.assertEqual(main(["preset", "game.nes", "--output", "project"]), 1)
        self.assertTrue(stderr.getvalue().startswith("error: "))
        self.assertIn('python -m pip install ".[studio]"', stderr.getvalue())
        self.assertEqual(1, len(stderr.getvalue().splitlines()))


class OutputGuardTests(unittest.TestCase):
    def test_a_rom_inside_the_output_folder_is_refused(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / "work"
            rom = output / "generated" / "assets" / "header.bin"
            rom.parent.mkdir(parents=True)
            rom.write_bytes(b"NES\x1a")
            with self.assertRaisesRegex(OutputError, "ROM lies inside"):
                guard_output(rom, output, replace=False)
            # Move the input out of generated/ so it leaves no untracked asset.
            safe_rom = rom.rename(output / "game.nes")
            guard_output(safe_rom, output, replace=False)

    def test_sources_edited_since_the_last_run_need_replace(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory)
            rom = output / "game.nes"
            source = output / "generated" / "src" / "main.asm"
            source.parent.mkdir(parents=True)
            source.write_text("; generated\n", encoding="utf-8")
            manifest = output / "retrolarium-project.json"
            manifest.write_text("{}", encoding="utf-8")
            then = time.time() - 60
            os.utime(manifest, (then, then))
            os.utime(source, (then, then))
            guard_output(rom, output, replace=False)
            source.write_text("; edited by hand\n", encoding="utf-8")
            with self.assertRaisesRegex(OutputError, "--replace"):
                guard_output(rom, output, replace=False)
            guard_output(rom, output, replace=True)

    def project(self, output: Path) -> tuple[Path, Path]:
        source = output / "generated" / "src" / "main.asm"
        source.parent.mkdir(parents=True)
        source.write_text("; generated\n", encoding="utf-8")
        manifest = output / "retrolarium-project.json"
        manifest.write_text("{}", encoding="utf-8")
        then = time.time() - 60
        os.utime(manifest, (then, then))
        os.utime(source, (then, then))
        return output / "game.nes", source

    def test_an_unfinished_run_is_reported_as_such(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory)
            rom, source = self.project(output)
            with self.assertRaises(KeyboardInterrupt):
                with guarded_output(rom, output, replace=False):
                    source.write_text("; half rewritten\n", encoding="utf-8")
                    raise KeyboardInterrupt
            self.assertTrue((output / RUN_MARKER).is_file())
            with self.assertRaisesRegex(OutputError, "did not finish") as caught:
                guard_output(rom, output, replace=False)
            self.assertNotIn("changed since", str(caught.exception))
            with guarded_output(rom, output, replace=True):
                pass
            self.assertFalse((output / RUN_MARKER).exists())

    def test_a_failed_run_that_rewrote_nothing_does_not_block_the_next(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory)
            rom, _source = self.project(output)
            with self.assertRaises(RuntimeError):
                with guarded_output(rom, output, replace=False):
                    raise RuntimeError("Ghidra failed")
            self.assertTrue((output / RUN_MARKER).is_file())
            guard_output(rom, output, replace=False)

    def test_unchanged_sources_can_be_generated_again_after_copying(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory)
            rom = output / "game.nes"
            with guarded_output(rom, output, replace=False):
                generated = output / "generated"
                generated.mkdir()
                source = generated / "main.asm"
                source.write_text("nop", encoding="utf-8")
            os.utime(source, (time.time() + 10,) * 2)
            guard_output(rom, output, replace=False)

    def test_old_binary_inputs_match_manifest_after_a_build(self) -> None:
        import hashlib
        import json

        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory)
            generated = output / "generated"
            data = generated / "data"
            data.mkdir(parents=True)
            binary = data / "opaque-000200.bin"
            binary.write_bytes(b"resource")
            item = {"path": "generated/data/opaque-000200.bin", "sha256": hashlib.sha256(b"resource").hexdigest()}
            (output / "retrolarium-project.json").write_text(
                json.dumps({"assets": {"items": [item]}}), encoding="utf-8"
            )
            (generated / "rebuilt.bin").write_bytes(b"rebuild")
            guard_output(output / "game.bin", output, replace=False)

    def test_binary_inputs_and_makefile_are_protected_even_with_restored_timestamps(self) -> None:
        for name in ("assets/chr.bin", "data/opaque-000200.bin", "Makefile", "src/game.asm"):
            with self.subTest(name=name), tempfile.TemporaryDirectory() as directory:
                output = Path(directory)
                rom = output / "game.nes"
                source = output / "generated" / name
                with guarded_output(rom, output, replace=False):
                    source.parent.mkdir(parents=True)
                    source.write_bytes(b"original")
                stamp = source.stat().st_mtime_ns
                source.write_bytes(b"modified")
                os.utime(source, ns=(stamp, stamp))
                with self.assertRaisesRegex(OutputError, "--replace"):
                    guard_output(rom, output, replace=False)
                guard_output(rom, output, replace=True)

    def test_a_finished_run_removes_its_mark(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / "new"
            with guarded_output(output.parent / "game.nes", output, replace=False):
                self.assertTrue((output / RUN_MARKER).is_file())
            self.assertFalse((output / RUN_MARKER).exists())


if __name__ == "__main__":
    unittest.main()
