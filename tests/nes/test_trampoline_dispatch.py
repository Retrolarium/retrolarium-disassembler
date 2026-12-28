from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from helpers import nrom16_image
from retrolarium_core.ines import parse_ines

from retrolarium_disassembler.facts import load_ghidra_facts
from retrolarium_disassembler.nes.pipeline import dispatch_entry_seeds
from retrolarium_disassembler.nes.pointers import accepted_code_entry_tables, detect_pointer_candidates


class TrampolineDispatchTests(unittest.TestCase):
    def case(
        self,
        *,
        split=False,
        vector=0x10,
        high_store=None,
        high_index="Y",
        helper=True,
        overlap=False,
        neighbors=False,
        shifted=False,
        adjacent=False,
    ):
        rom = bytearray(nrom16_image())
        rows = []

        def emit(address, raw, mnemonic, operands="", flow="FALL_THROUGH", targets=""):
            data = bytes.fromhex(raw)
            rom[16 + address - 0xC000 : 16 + address - 0xC000 + len(data)] = data
            rows.append(
                f"PRG0\tPRG0\t{address:04X}\t{len(data)}\t{raw}\t{mnemonic}\t{operands}\t{targets}\t{flow}\t\t\n"
            )
            return address + len(data)

        def store(address, destination):
            raw = (
                f"85 {destination:02X}" if destination < 0x100 else f"8D {destination & 255:02X} {destination >> 8:02X}"
            )
            return emit(address, raw, "STA", f"0x{destination:04x}")

        high_store = (vector & 0xFF00) | ((vector + 1) & 255) if high_store is None else high_store
        high_table = 0xC105 if split else 0xC101
        cursor = emit(0xC000, "B9 00 C1", "LDA", "0xc100,Y")
        cursor = store(cursor, vector)
        cursor = emit(
            cursor,
            f"{'B9' if high_index == 'Y' else 'BD'} {high_table & 255:02X} {high_table >> 8:02X}",
            "LDA",
            f"0x{high_table:04x},{high_index}",
        )
        cursor = store(cursor, high_store)
        cursor = emit(cursor, "20 80 C0", "JSR", "0xc080", "UNCONDITIONAL_CALL", "C080")
        emit(cursor, "60", "RTS", flow="TERMINATOR")
        if helper:
            emit(0xC080, f"6C {vector & 255:02X} {vector >> 8:02X}", "JMP", f"(0x{vector:04x})", "COMPUTED_JUMP")
        else:
            emit(0xC080, "60", "RTS", flow="TERMINATOR")
        for address in (0xC210, 0xC220, 0xC230, 0xC240):
            emit(address, "60", "RTS", flow="TERMINATOR")
        # A fifth real handler has no backend fact yet; dispatch seeds must find it.
        rom[16 + 0x250] = 0x60
        table = "30 10 40 50 20 C2 C2 C2 C2 C2" if split else "30 C2 10 C2 40 C2 50 C2 20 C2"
        if overlap:
            # The last six words happen to form two monotonic lanes. Their
            # structural score must not displace the whole consumed table.
            table = "50 C3 30 C2 70 C2 10 C2 90 C2 40 C2 A0 C2 80 C2"
        if shifted:
            table = "80 D1 90 C3 A0 D2 B0 C4 C0 D3 00 00"
        if adjacent:
            table = "10 C2 20 C2 50 C2 00 D0 40 D0 80 D0 C0 D0"
            emit(0xC090, "B9 06 C1", "LDA", "0xc106,Y")
        payload = bytes.fromhex(table)
        rom[16 + 0x100 : 16 + 0x100 + len(payload)] = payload
        if neighbors:
            rom[16 + 0xFE : 16 + 0x100] = bytes.fromhex("10 C2")
            rom[16 + 0x10A : 16 + 0x10C] = bytes.fromhex("01 C0")
        image = parse_ines(bytes(rom))
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "facts.tsv"
            path.write_text(
                "block\tspace\taddress\tlength\tbytes\tmnemonic\toperands\tflows\tflow_type\tsymbol\tfunction\n"
                + "".join(rows),
                encoding="utf-8",
            )
            facts = load_ghidra_facts(path, image)
        return image, facts, detect_pointer_candidates(image, facts)

    def test_jsr_indirect_trampoline_seeds_an_undecoded_word_table_handler(self):
        image, facts, candidates = self.case()
        table = next(item for item in accepted_code_entry_tables(candidates) if item.cpu_start == 0xC100)
        self.assertEqual("nes.u16le", table.schema_id)
        self.assertIn("dispatch_reference=jsr_jmp_indirect", table.evidence)
        self.assertEqual([0xC230, 0xC210, 0xC240, 0xC250, 0xC220], [entry.target for entry in table.entries])
        self.assertEqual({0: (0xC250,)}, dispatch_entry_seeds(image, facts, candidates))

    def test_dispatch_starts_at_the_low_byte(self):
        _, _, candidates = self.case(shifted=True)
        tables = accepted_code_entry_tables(candidates)
        self.assertEqual([(t.cpu_start, len(t.entries)) for t in tables], [(0xC100, 5)])

    def test_three_handlers_before_a_separate_data_reference(self):
        image, facts, candidates = self.case(adjacent=True)
        self.assertEqual({0: (0xC250,)}, dispatch_entry_seeds(image, facts, candidates))

    def test_neighbors_do_not_hide_the_referenced_table(self):
        image, facts, candidates = self.case(neighbors=True)
        self.assertEqual({0: (0xC250,)}, dispatch_entry_seeds(image, facts, candidates))

    def test_complete_dispatch_table_beats_a_high_scoring_structural_suffix(self):
        _, _, candidates = self.case(overlap=True)
        table = next(item for item in accepted_code_entry_tables(candidates) if item.cpu_start == 0xC100)
        self.assertEqual(8, len(table.entries))
        suffix = next(
            item
            for item in candidates
            if item.candidate_id.startswith("PtrTableInterleaved") and item.cpu_start == 0xC104
        )
        self.assertEqual("rejected", suffix.status)
        self.assertIn("overlaps_stronger_candidate", suffix.contradictions)

    def test_nonadjacent_array_layout_is_not_guessed_from_a_trampoline(self):
        _, _, candidates = self.case(split=True)
        self.assertFalse(any(item.cpu_start == 0xC100 for item in accepted_code_entry_tables(candidates)))

    def test_unrelated_high_store_does_not_promote_a_lookalike(self):
        _, _, candidates = self.case(high_store=0x12)
        self.assertFalse(any(item.cpu_start == 0xC100 for item in accepted_code_entry_tables(candidates)))

    def test_different_index_registers_do_not_prove_a_pointer_pair(self):
        _, _, candidates = self.case(high_index="X")
        self.assertFalse(any(item.cpu_start == 0xC100 for item in accepted_code_entry_tables(candidates)))

    def test_an_ordinary_subroutine_is_not_a_dispatch_trampoline(self):
        _, _, candidates = self.case(helper=False)
        self.assertFalse(any(item.cpu_start == 0xC100 for item in accepted_code_entry_tables(candidates)))

    def test_indirect_jump_page_wrap_uses_the_same_6502_page(self):
        _, _, candidates = self.case(vector=0xFF)
        self.assertTrue(any(item.cpu_start == 0xC100 for item in accepted_code_entry_tables(candidates)))
        _, _, wrong = self.case(vector=0xFF, high_store=0x100)
        self.assertFalse(any(item.cpu_start == 0xC100 for item in accepted_code_entry_tables(wrong)))


if __name__ == "__main__":
    unittest.main()
