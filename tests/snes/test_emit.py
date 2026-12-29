from __future__ import annotations

import sys
from pathlib import Path
import tempfile
import unittest


sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "src"))

from retrolarium_disassembler.snes.analysis import analyze_snes
from retrolarium_disassembler.snes.emit import emit_project
from retrolarium_disassembler.snes.pointers import detect_pointer_candidates
from retrolarium_disassembler.snes.symbols import generate_symbols
from snes.builders import probe_image


class SnesEmitTests(unittest.TestCase):
    def test_mirrored_branch_preserves_encoded_distance(self):
        from dataclasses import replace
        from retrolarium_disassembler.snes.analysis import CpuState
        from retrolarium_disassembler.snes.emit import _format_instruction

        data = bytearray(0x400000)
        data[0x200000] = 0xDB
        for raw in (bytes.fromhex("80 0E"), bytes.fromhex("82 0D 00")):
            data[0x207FF0 : 0x207FF0 + len(raw)] = raw
            image = replace(probe_image("lorom"), data=bytes(data))
            result = analyze_snes(image, [(0x407FF0, CpuState(1, 1, 1, None, 0x40, None, None))])
            branch = next(i for i in result.instructions if i.mnemonic in {"BRA", "BRL"})
            self.assertEqual(branch.flows[0].target, 0x408000)
            self.assertIsNone(_format_instruction(image, branch, {}, {0x207FF0, 0x200000}))

    def test_copier_header_is_a_build_input(self):
        from retrolarium_disassembler.snes.emit import _write_makefile

        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "Makefile"
            for copier in (True, False):
                _write_makefile(path, copier)
                self.assertEqual("assets/copier-header.bin" in path.read_text(), copier)

    def test_emits_modular_exact_first_projects_for_both_mappings(self) -> None:
        expected_units = {"lorom": 4, "hirom": 2}
        for mapping in ("lorom", "hirom"):
            image = probe_image(mapping)
            analysis = analyze_snes(image)
            pointers = detect_pointer_candidates(image, analysis)
            symbols = generate_symbols(image, analysis, pointers)
            with tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                result = emit_project(root, image, analysis, pointers, symbols)
                main = (root / "main.asm").read_text(encoding="utf-8")
                sources = "\n".join((root / unit).read_text(encoding="utf-8") for unit in result.bank_units)
                header = (root / "src/header.asm").read_text(encoding="utf-8")

                self.assertEqual(expected_units[mapping], len(result.bank_units))
                self.assertEqual(
                    len(image.data),
                    (
                        result.instruction_bytes
                        + result.instruction_fallback_bytes
                        + result.pointer_bytes
                        + result.header_bytes
                        + result.raw_bytes
                    ),
                )
                self.assertEqual(0, result.instruction_fallback_bytes)
                self.assertNotIn(".incbin", sources.lower())
                self.assertNotIn(".incbin", main.lower())
                self.assertIn("jsr .loword(Sub_SNES_00901B)", sources)
                self.assertIn("jsl Sub_SNES_009023", sources)
                self.assertIn(".faraddr Entry_SNES_009000", sources)
                self.assertIn(".lobytes Entry_SNES_009000", sources)
                self.assertIn("native nmi", header)
                self.assertTrue((root / "linker.cfg").is_file())
                self.assertTrue((root / "Makefile").is_file())

    def test_conflicting_hirom_aliases_stay_raw_in_every_order(self):
        from dataclasses import replace
        from retrolarium_disassembler.snes.analysis import CpuState

        image = probe_image("hirom")
        data = bytearray(image.data)
        data[0x9000:0x9004] = bytes.fromhex("A9 00 EA 6B")
        image = replace(image, data=bytes(data))
        entries = [
            (address, CpuState(0, width, 1, None, address >> 16, None, None))
            for address, width in ((0x009000, 1), (0x409000, 0), (0x809000, 1))
        ]
        analysis = analyze_snes(image, entries)
        self.assertEqual([2, 3, 2], [i.length for i in analysis.instructions if i.physical_offset == 0x9000])
        for order in (
            analysis.instructions,
            analysis.instructions[::-1],
            analysis.instructions[1:] + analysis.instructions[:1],
        ):
            with tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                result = emit_project(root, image, replace(analysis, instructions=order), (), ())
                source = (root / result.bank_units[0]).read_text(encoding="utf-8")
                self.assertNotIn("__Rom_009000:", source)
                self.assertNotIn("__Rom_009002:", source)
                self.assertIn("__Rom_009003:", source)

    def test_far_table_spanning_hirom_banks_is_emitted_once(self) -> None:
        from retrolarium_core.snes import parse_snes

        data = bytearray(probe_image("hirom").data + bytes(0x10000))
        data[0x1FFFD:0x20006] = bytes.fromhex("00 90 00 23 90 00 27 90 00")
        image = parse_snes(bytes(data))
        analysis = analyze_snes(image)
        pointers = detect_pointer_candidates(image, analysis)
        symbols = generate_symbols(image, analysis, pointers)
        with tempfile.TemporaryDirectory() as directory:
            result = emit_project(Path(directory), image, analysis, pointers, symbols)
            self.assertIn("pointer table at ROM $01FFFD crosses banks: kept as bytes", result.diagnostics)
            self.assertEqual(3, len(result.bank_units))

    def test_a_hirom_image_ending_in_half_a_bank_is_emitted_whole(self) -> None:
        from retrolarium_core.snes import parse_snes
        from helpers import cartridge

        data = bytearray(cartridge("hirom", size=0x18000))
        data[0x9000] = 0xDB  # STP at the reset vector
        image = parse_snes(bytes(data))
        analysis = analyze_snes(image)
        pointers = detect_pointer_candidates(image, analysis)
        symbols = generate_symbols(image, analysis, pointers)
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            result = emit_project(root, image, analysis, pointers, symbols)
            self.assertEqual(2, len(result.bank_units))
            linker = (root / "linker.cfg").read_text(encoding="utf-8")
            self.assertIn("size = $8000", linker)
            self.assertIn("BANK00: start = $C00000", linker)
            self.assertIn("BANK01: start = $C10000", linker)


if __name__ == "__main__":
    unittest.main()
