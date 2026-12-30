from __future__ import annotations

import sys
from pathlib import Path
import tempfile
import unittest


sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "src"))
sys.path.insert(0, str(Path(__file__).resolve().parents[3] / "retrolarium-core" / "python"))

from retrolarium_core.snes import (
    LOROM_HEADER_OFFSET,
    cartridge_checksum,
    parse_snes,
)
from retrolarium_disassembler.snes.analysis import (
    OPCODES,
    CpuState,
    analysis_manifest,
    analyze_snes,
    validate_backend_facts,
)
from retrolarium_disassembler.facts import FactError, load_snes_ghidra_facts
from helpers import cartridge


def image_with_code(code: bytes):
    data = bytearray(cartridge("lorom"))
    data[0x1000 : 0x1000 + len(code)] = code
    header = LOROM_HEADER_OFFSET
    data[header + 0x20 : header + 0x40] = bytes(0x20)
    data[header + 0x3C : header + 0x3E] = (0x9000).to_bytes(2, "little")
    data[header + 0x1C : header + 0x20] = bytes(4)
    checksum = (cartridge_checksum(data) + 0x1FE) & 0xFFFF
    data[header + 0x1C : header + 0x1E] = (checksum ^ 0xFFFF).to_bytes(2, "little")
    data[header + 0x1E : header + 0x20] = checksum.to_bytes(2, "little")
    return parse_snes(bytes(data))


class SnesAnalysisTests(unittest.TestCase):
    def test_known_carry_prunes_impossible_width_change(self):
        for code in ("18 FB B0 02 C2 20 A9 12 DB", "38 90 02 A9 12 DB C2 20 DB"):
            result = analyze_snes(image_with_code(bytes.fromhex(code)))
            self.assertFalse(any(d.kind == "ambiguous-width" for d in result.diagnostics))
            self.assertTrue(any(i.mnemonic == "LDA" and i.length == 2 for i in result.instructions))
            branch = next(i for i in result.instructions if i.mnemonic in {"BCC", "BCS"})
            self.assertEqual(len(branch.flows), 2)

    def test_memory_increment_preserves_accumulator_for_tcd(self):
        result = analyze_snes(image_with_code(bytes.fromhex("18 FB C2 20 A9 34 12 E6 20 5B 00")))
        transfer = next(i for i in result.instructions if i.mnemonic == "TCD")
        self.assertEqual(0x1234, transfer.state_after.direct_page)

    def test_stack_relative_store_changes_pushed_bank(self):
        image = image_with_code(bytes.fromhex("4B A9 12 83 01 AB DB"))
        pull = next(i for i in analyze_snes(image).instructions if i.mnemonic == "PLB")
        self.assertEqual(pull.state_after.dbr, 0x12)

    def test_closed_loop_has_no_return_into_data(self):
        image = image_with_code(bytes.fromhex("20 09 90 12 90 34 90 56 90 80 FE"))
        self.assertEqual([x.logical_address for x in analyze_snes(image).instructions], [0x9000, 0x9009])

    def test_reserved_vector_does_not_widen_reset(self):
        from dataclasses import replace

        image = image_with_code(bytes.fromhex("A9 01 DB"))
        reserved = replace(image.vector_table[0], cpu_address=0x9000, rom_offset=0x1000, raw_value=0x9000)
        modified = replace(image, vector_table=(reserved, *image.vector_table[1:]))
        self.assertEqual([i.length for i in analyze_snes(modified).instructions], [2, 1])

    @staticmethod
    def write_facts(path: Path, rows: list[str]) -> None:
        path.write_text(
            "block\tspace\taddress\tlength\tbytes\tmnemonic\toperands\tflows\t"
            "references\tflow_type\tsymbol\tfunction\n" + "\n".join(rows) + "\n",
            encoding="utf-8",
        )

    def test_opcode_table_covers_every_w65c816_opcode(self) -> None:
        self.assertEqual(256, len(OPCODES))
        self.assertEqual(("BRK", "imm8"), OPCODES[0x00])
        self.assertEqual(("JSL", "long"), OPCODES[0x22])
        self.assertEqual(("REP", "imm8"), OPCODES[0xC2])
        self.assertEqual(("XCE", "imp"), OPCODES[0xFB])

    def test_tracks_native_transition_widths_calls_and_branch_truth(self) -> None:
        code = bytes.fromhex(
            "78 18 FB C2 30 A9 34 12 A2 78 56 E2 20 A9 12 "
            "20 18 90 22 20 90 00 80 09 C2 20 A9 BC 9A E2 "
            "20 60 6B CB 80 FD 40 40"
        )
        result = analyze_snes(image_with_code(code))
        facts = {item.logical_address: item for item in result.instructions}

        self.assertEqual(3, facts[0x009005].length)
        self.assertEqual(3, facts[0x009008].length)
        self.assertEqual(2, facts[0x00900D].length)
        self.assertEqual(
            (0, 0, 0),
            (
                facts[0x009005].state_before.e,
                facts[0x009005].state_before.m,
                facts[0x009005].state_before.x,
            ),
        )
        self.assertEqual(0x1000, facts[0x009000].physical_offset)
        self.assertEqual(
            [("call", 0x009020), ("fallthrough", 0x009016)],
            [(flow.kind, flow.target) for flow in facts[0x009012].flows],
        )
        self.assertEqual(
            [("branch", 0x009021)],
            [(flow.kind, flow.target) for flow in facts[0x009016].flows],
        )
        self.assertFalse(any(item.kind == "ambiguous-width" for item in result.diagnostics))
        manifest = analysis_manifest(result)
        self.assertEqual("retrolarium.snes.state-analysis", manifest["schema"])

    def test_a_call_returns_with_the_width_its_callee_leaves(self) -> None:
        # CLC; XCE; REP #$20; JSR $900B; LDA #$12; STP ... $900B: SEP #$20; RTS.
        # The callee goes back to an 8-bit accumulator: LDA takes one byte and
        # STP stays an instruction.
        code = bytes.fromhex("18 FB C2 20 20 0B 90 A9 12 DB EA E2 20 60")
        result = analyze_snes(image_with_code(code), [(0x009000, CpuState(1, 1, 1, None, 0, 0, 0))])
        facts = {item.logical_address: item for item in result.instructions}
        self.assertEqual(2, facts[0x009007].length)
        self.assertEqual("STP", facts[0x009009].mnemonic)

    def test_sep_preserves_each_callers_index_width(self) -> None:
        code = bytes.fromhex("20 0D 90 A2 01 DB 20 0D 90 A2 02 00 DB E2 20 60")
        seeds = [(pc, CpuState(0, 0, x, None, 0, 0, 0)) for pc, x in ((0x9000, 1), (0x9006, 0))]
        result = analyze_snes(image_with_code(code), seeds)
        self.assertEqual([i.length for i in result.instructions if i.mnemonic == "LDX"], [2, 3])

    def test_nested_and_looping_calls_recompute_widths(self) -> None:
        for hex_code, pc in (
            ("18 FB C2 10 E2 20 A9 01 C2 20 20 0F 90 80 F7 E2 20 60", 0x9006),
            ("18 FB C2 30 20 0A 90 A9 12 DB 20 0E 90 60 E2 20 60", 0x9007),
        ):
            result = analyze_snes(image_with_code(bytes.fromhex(hex_code)))
            self.assertEqual(2, next(i.length for i in result.instructions if i.logical_address == pc))
            self.assertFalse(any(d.kind == "ambiguous-width" for d in result.diagnostics))

    def test_indirect_call_and_block_move(self) -> None:
        seed = [(0x9000, CpuState(0, 0, 0, None, 0, 0, 0))]
        result = analyze_snes(image_with_code(bytes.fromhex("FC 00 91 A9 12 DB")), seed)
        self.assertIn(("ambiguous-width", 0x9003), {(d.kind, d.logical_address) for d in result.diagnostics})
        for code in ("E2 20 A9 12", "E2 10 A2 12"):
            result = analyze_snes(image_with_code(bytes.fromhex(f"FC 00 91 {code} DB")), seed)
            self.assertEqual(result.instructions[-1].logical_address, 0x9007)
        for opcode in ("54", "44"):
            result = analyze_snes(image_with_code(bytes.fromhex(f"A9 FF 00 {opcode} 7E 04 5B DB")), seed)
            after = result.instructions[-1].state_before
            self.assertEqual((after.dbr, after.direct_page), (0x7E, 0xFFFF))

    def test_unresolved_tail_does_not_inherit_the_other_return_width(self):
        code = bytes.fromhex("18 FB C2 30 20 10 90 A9 12 DB").ljust(16, bytes(1)) + bytes.fromhex("F0 01 60 6C 20 90")
        result = analyze_snes(image_with_code(code), [(0x9000, CpuState(1, 1, 1, None, 0, 0, 0))])
        self.assertIn(("ambiguous-width", 0x9007), {(d.kind, d.logical_address) for d in result.diagnostics})

    def test_many_independent_joins(self) -> None:
        image = image_with_code(bytes([0xDB]) * 1100)
        seeds = [(pc, CpuState(0, 0, 0, carry, 0, 0, 0)) for pc in range(0x9000, 0x9000 + 1100) for carry in (0, 1)]
        result = analyze_snes(image, seeds)
        self.assertEqual(len(result.instructions), 1100)
        self.assertEqual(len(result.diagnostics), 1100)

    def test_mutual_calls_agree_in_both_address_orders(self) -> None:
        widths = []
        for x, y in ((0x9020, 0x9030), (0x9030, 0x9020)):
            code = bytearray(0x40)
            code[:11] = bytes.fromhex("18 FB C2 20 20") + y.to_bytes(2, "little") + bytes.fromhex("A9 34 12 DB")
            code[x - 0x9000 : x - 0x9000 + 8] = bytes.fromhex("E2 20 F0 03 20") + y.to_bytes(2, "little") + b"\x60"
            code[y - 0x9000 : y - 0x9000 + 4] = b"\x20" + x.to_bytes(2, "little") + b"\x60"
            result = analyze_snes(image_with_code(code))
            facts = {item.logical_address: item for item in result.instructions}
            if 0x9007 in facts:
                widths.append(facts[0x9007].length)
            else:
                self.assertIn(("ambiguous-width", 0x9007), {(d.kind, d.logical_address) for d in result.diagnostics})
                widths.append(None)
        self.assertIn(widths, ([2, 2], [None, None]))

    def test_deep_call_graph_reaches_the_last_routine(self) -> None:
        code = bytearray()
        for index in range(5000):
            code += b"\x20" + (0x9000 + 4 * (index + 1)).to_bytes(2, "little") + b"\x60"
        code += bytes.fromhex("E2 20 60")
        result = analyze_snes(image_with_code(code))
        self.assertEqual(0x9000 + 5000 * 4 + 2, result.instructions[-1].logical_address)
        self.assertEqual(10002, len(result.instructions))

    def test_arithmetic_sets_the_carry_xce_reads(self) -> None:
        # Native, 16-bit A: LDA #$FFFF; CLC; ADC #$0001 (carry set); XCE back
        # to emulation, where LDA #$34 is one byte; STP.
        code = bytes.fromhex("A9 FF FF 18 69 01 00 FB A9 34 DB")
        result = analyze_snes(image_with_code(code), [(0x009000, CpuState(0, 0, 1, None, 0, 0, 0))])
        facts = {item.logical_address: item for item in result.instructions}
        self.assertIsNone(facts[0x009004].state_after.carry)
        self.assertNotEqual(3, facts.get(0x009008).length if 0x009008 in facts else 0)
        self.assertNotIn(
            0x00900A, {address for address, item in facts.items() if address < 0x00900A < address + item.length}
        )

    def test_tracks_pbr_dbr_and_direct_page_evidence(self) -> None:
        code = bytes.fromhex("18 FB 4B AB C2 20 A9 34 12 5B DB")
        result = analyze_snes(
            image_with_code(code),
            [(0x009000, CpuState(1, 1, 1, None, 0, 0, 0))],
        )
        facts = {item.logical_address: item for item in result.instructions}
        self.assertEqual(0, facts[0x009003].state_after.dbr)
        self.assertEqual(0x1234, facts[0x009009].state_after.direct_page)
        self.assertEqual(0, facts[0x009009].state_after.pbr)

    def test_conflicting_widths_stop_before_ambiguous_immediate(self) -> None:
        code = bytes.fromhex("D0 04 C2 20 80 00 A9 34 12 DB")
        result = analyze_snes(
            image_with_code(code),
            [(0x009000, CpuState(0, 1, 1, None, 0, 0, 0))],
        )
        kinds = {item.kind for item in result.diagnostics}
        addresses = {item.logical_address for item in result.instructions}
        self.assertIn("state-conflict", kinds)
        self.assertIn("ambiguous-width", kinds)
        self.assertNotIn(0x009006, addresses)
        self.assertNotIn(0x009008, addresses)

    def test_accepts_only_backend_facts_confirmed_by_state_and_bytes(self) -> None:
        image = image_with_code(bytes.fromhex("EA DB"))
        result = analyze_snes(image)
        with tempfile.TemporaryDirectory() as directory:
            facts_path = Path(directory) / "facts.tsv"
            self.write_facts(
                facts_path,
                [
                    "SNES_ROM\tbus\t9000\t1\tEA\tNOP\t\t\t\tFALL_THROUGH\t\t",
                    "SNES_ROM\tbus\t9001\t1\tDB\tSTP\t\t\t\tTERMINATOR\t\t",
                    "SNES_ROM\tbus\t9002\t1\tFF\tSBC\t\t\t\tFALL_THROUGH\t\t",
                ],
            )
            backend = load_snes_ghidra_facts(facts_path, image, physical_bank=0)
            accepted = validate_backend_facts(result, backend)
            self.assertEqual({0x1000, 0x1001}, set(accepted))

            self.write_facts(
                facts_path,
                ["SNES_ROM\tbus\t9000\t2\tEA DB\tNOP\t\t\t\tFALL_THROUGH\t\t"],
            )
            backend = load_snes_ghidra_facts(facts_path, image, physical_bank=0)
            with self.assertRaisesRegex(FactError, "boundary disagrees"):
                validate_backend_facts(result, backend)


if __name__ == "__main__":
    unittest.main()
