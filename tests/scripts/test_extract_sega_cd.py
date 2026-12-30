from pathlib import Path
import sys
import subprocess
from unittest import mock
import tempfile
import unittest


sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from tools.references import extract_sega_cd
from tools.references.extract_sega_cd import SYNC, data_track_from_cue, mode1_raw_to_iso


class ExtractSegaCdTests(unittest.TestCase):
    def test_force_replaces_only_after_complete_extraction(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            for name in ("input.chd", "chdman", "7z"):
                (root / name).touch()
            output = root / "output"
            (output / "disc-files").mkdir(parents=True)
            (output / "disc-files/obsolete.mmd").write_bytes(b"old")
            (output / "disc-track2.bin").write_bytes(b"old audio")

            def run(command, **kwargs):
                if "extractcd" in command:
                    cue = Path(command[command.index("-o") + 1])
                    cue.write_text('FILE "disc-track1.bin" BINARY\n  TRACK 01 MODE1/2352\n')
                    cue.with_name("disc-track1.bin").write_bytes(SYNC + bytes((0, 0, 0, 1)) + bytes(2336))
                elif command[1] == "x":
                    Path(command[3][2:], "current.mmd").write_bytes(b"new")
                return subprocess.CompletedProcess(command, 0)

            arguments = [
                "extract",
                str(root / "input.chd"),
                "--output",
                str(output),
                "--chdman",
                str(root / "chdman"),
                "--sevenzip",
                str(root / "7z"),
                "--force",
            ]
            with (
                mock.patch.object(sys, "argv", arguments),
                mock.patch.object(
                    extract_sega_cd.subprocess, "run", side_effect=subprocess.CalledProcessError(1, ["verify"])
                ),
                self.assertRaises(subprocess.CalledProcessError),
            ):
                extract_sega_cd.main()
            self.assertEqual((output / "disc-files/obsolete.mmd").read_bytes(), b"old")
            with (
                mock.patch.object(sys, "argv", arguments),
                mock.patch.object(extract_sega_cd.subprocess, "run", side_effect=run),
            ):
                extract_sega_cd.main()
            self.assertFalse((output / "disc-files/obsolete.mmd").exists())
            self.assertFalse((output / "disc-track2.bin").exists())
            self.assertEqual((output / "disc-files/current.mmd").read_bytes(), b"new")

    def test_raw_mode1_sectors_are_stripped_without_audio_or_headers(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            track = root / "disc-track1.bin"
            payloads = [bytes([1]) * 2048, bytes([2]) * 2048]
            track.write_bytes(b"".join(SYNC + b"\0\0\0\1" + payload + bytes(288) for payload in payloads))
            cue = root / "disc.cue"
            cue.write_text('FILE "disc-track1.bin" BINARY\n  TRACK 01 MODE1/2352\n', encoding="utf-8")
            output = root / "disc.iso"
            self.assertEqual(track, data_track_from_cue(cue))
            self.assertEqual(2, mode1_raw_to_iso(track, output))
            self.assertEqual(b"".join(payloads), output.read_bytes())

    def test_invalid_sector_is_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            track = root / "bad.bin"
            track.write_bytes(bytes(2352))
            with self.assertRaisesRegex(ValueError, "invalid Mode 1 sector"):
                mode1_raw_to_iso(track, root / "bad.iso")


if __name__ == "__main__":
    unittest.main()
