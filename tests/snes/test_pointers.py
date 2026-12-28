from __future__ import annotations

import sys
from pathlib import Path
import unittest


sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "src"))
sys.path.insert(0, str(Path(__file__).resolve().parents[3] / "retrolarium-core" / "python"))

from retrolarium_disassembler.snes.analysis import analyze_snes
from retrolarium_disassembler.snes.pointers import (
    accepted_pointer_tables,
    detect_pointer_candidates,
)
from retrolarium_disassembler.snes.symbols import generate_symbols
from snes.builders import probe_image


class SnesPointerTests(unittest.TestCase):
    def test_short_near_run_does_not_consume_first_far_entry(self) -> None:
        from dataclasses import replace
        from retrolarium_disassembler.snes.pointers import _u16_candidates, _u24_candidates, _resolve_overlaps

        data = bytes.fromhex("00 90 00 90 10 90 20 90 00 30 90 00 40 90 00")
        image = replace(probe_image("lorom"), data=data + bytes(0x2000))
        starts = set(range(0x9000, 0x9050, 16))
        far = _u24_candidates(image, set(), set(), starts)
        near = _u16_candidates(
            image, set(), set(), starts, frozenset(c.physical_start for c in far if c.status == "accepted")
        )
        kept = accepted_pointer_tables(_resolve_overlaps(near + far))
        self.assertEqual([(t.schema_id, t.physical_start) for t in kept], [("snes.u24le.far", 6)])

    def test_split_lengths_have_distinct_ids_and_compete_for_bytes(self) -> None:
        from dataclasses import replace
        from retrolarium_disassembler.snes.pointers import _split_candidates, _resolve_overlaps

        data = bytes([0x41]) * 256 + bytes.fromhex("00 10 20 80 80 80 80 80 80 80 80 80") + bytes(40)
        image = replace(probe_image("lorom"), data=data)
        candidates = _split_candidates(image, {0, 16, 32, 128}, set(), {0x808000, 0x808010, 0x808020, 0x808080})
        tables = [t for t in _resolve_overlaps(candidates) if t.physical_start == 256]
        self.assertEqual({len(t.entries) for t in tables}, {3, 4})
        self.assertEqual(len({t.candidate_id for t in tables}), len(tables))
        self.assertEqual([len(t.entries) for t in accepted_pointer_tables(tables)], [4])

    def test_repeated_handlers_and_long_tables(self) -> None:
        from dataclasses import replace
        from retrolarium_disassembler.snes.pointers import _u16_candidates, _u24_candidates

        image = probe_image("lorom")
        for size, detect in ((2, _u16_candidates), (3, _u24_candidates)):
            for ids in ([0, 0, 1, 2, 3], [0, 1, 2, 0, 3, 4, 5], list(range(70))):
                targets = [0x9000 + i for i in ids]
                data = b"".join(pc.to_bytes(size, "little") for pc in targets)
                sample = replace(image, data=data + bytes(0x2000))
                found = detect(sample, set(), set(), set(targets))
                self.assertEqual([e.target for e in found[0].entries], targets)

    def test_repeated_relative_and_split_handlers(self) -> None:
        from dataclasses import replace
        from retrolarium_disassembler.snes.pointers import _relative_candidates, _split_candidates

        targets = [0x9000, 0x9004, 0x9008, 0x9000, 0x900C]
        relative = b"".join((n - 0x8000).to_bytes(2, "little") for n in targets)
        split = bytes((n >> shift) & 255 for shift in (0, 8, 16) for n in targets)
        for data, detect in ((relative, _relative_candidates), (split, _split_candidates)):
            image = replace(probe_image("lorom"), data=data + bytes(20))
            found = detect(image, set(), set(), set(targets))
            self.assertIn(targets, [[e.target for e in candidate.entries] for candidate in found])

    def test_recovers_all_probe_schemas_in_both_mappings(self) -> None:
        expected = {
            "snes.u16le.current-bank": (0x9029, (0x9000, 0x901B, 0x9024, 0x9027)),
            "snes.u24le.far": (0x9031, (0x9000, 0x9023, 0x9027)),
            "snes.split-lo-hi-bank": (0x903A, (0x9000, 0x901B, 0x9024, 0x9027)),
            "snes.s16le.table-base": (0x9046, (0x9000, 0x901B, 0x9024, 0x9027)),
        }
        layouts = {}
        for mapping in ("lorom", "hirom"):
            image = probe_image(mapping)
            candidates = accepted_pointer_tables(detect_pointer_candidates(image, analyze_snes(image)))
            by_schema = {
                candidate.schema_id: candidate
                for candidate in candidates
                if candidate.schema_id != "snes.vectors.u16le.bank00"
            }
            self.assertEqual(set(expected), set(by_schema))
            for schema_id, (logical, targets) in expected.items():
                self.assertEqual(logical, by_schema[schema_id].logical_start)
                self.assertEqual(
                    targets,
                    tuple(entry.target for entry in by_schema[schema_id].entries),
                )
            layouts[mapping] = {schema: candidate.physical_start for schema, candidate in by_schema.items()}
        self.assertNotEqual(layouts["lorom"], layouts["hirom"])

    def test_symbols_are_logically_stable_across_lorom_and_hirom(self) -> None:
        generated = []
        for mapping in ("lorom", "hirom"):
            image = probe_image(mapping)
            analysis = analyze_snes(image)
            pointers = detect_pointer_candidates(image, analysis)
            symbols = generate_symbols(image, analysis, pointers)
            generated.append({(symbol.name, symbol.kind, symbol.logical_address) for symbol in symbols})
            by_address = {symbol.logical_address: symbol for symbol in symbols}
            self.assertEqual("entry", by_address[0x9000].kind)
            self.assertEqual("subroutine", by_address[0x901B].kind)
            self.assertEqual("subroutine", by_address[0x9023].kind)
            self.assertEqual("table", by_address[0x9029].kind)
            self.assertTrue(by_address[0x9027].aliases)
        self.assertEqual(generated[0], generated[1])


if __name__ == "__main__":
    unittest.main()
