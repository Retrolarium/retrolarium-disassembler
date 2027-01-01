"""Mega Drive analysis pipeline with versioned, backend-neutral artifacts."""

from __future__ import annotations

from retrolarium_disassembler import AnalysisError

import json
import hashlib
from collections.abc import Mapping, Sequence
from dataclasses import asdict
from pathlib import Path

from retrolarium_core.contracts import validate_megadrive_disassembly_manifest
from retrolarium_disassembler.containers import run_container_build
from retrolarium_disassembler.files import sha256_file, write_json_atomic
from retrolarium_disassembler.facts import (
    InstructionFact,
    load_megadrive_ghidra_facts,
    load_z80_ghidra_facts,
)
from retrolarium_disassembler.ghidra import GhidraArtifacts, run_megadrive_analysis, run_z80_analysis
from retrolarium_core.megadrive import MegaDriveImage, image_manifest, load_megadrive
from retrolarium_disassembler.m68k.abstract import (
    discover_packed_orphan_candidates,
    discover_object_field_handler_candidates,
    discover_ram_handler_candidates,
    interpret_trusted_cfg,
    retain_trusted_instruction_facts,
)
from retrolarium_disassembler.m68k.seeds import DecoderSeed, discover_initial_decoder_seeds
from retrolarium_disassembler.m68k.records.ram_copies import discover_descriptor_ram_code_seeds
from retrolarium_disassembler.m68k.repair.unused import UnusedCodeCandidate, discover_validated_unused_candidates
from retrolarium_disassembler.m68k.records.packed import discover_packed_orphan_closure
from retrolarium_disassembler.m68k.returns import discover_returning_call_seeds
from retrolarium_disassembler.m68k.callbacks.register import discover_register_callback_seeds
from retrolarium_disassembler.m68k.callbacks.abi import discover_callback_abi_seeds
from retrolarium_disassembler.m68k.records.constructor import (
    discover_constructor_record_seeds,
    discover_tail_allocator_callback_seeds,
)
from retrolarium_disassembler.m68k.dispatch.reaching import discover_reaching_word_dispatch_seeds
from retrolarium_disassembler.m68k.bytecode_cursor import discover_bytecode_cursor_seeds
from retrolarium_disassembler.m68k.dispatch.ram import discover_inline_trap_calls
from retrolarium_disassembler.m68k.frames.inline_calls import discover_inline_subroutine_calls
from retrolarium_disassembler.m68k.frames.inline_operands import InlineOperandProver, discover_inline_operand_calls
from retrolarium_disassembler.m68k.frames.link_continuations import discover_link_continuation_seeds
from retrolarium_disassembler.m68k.dispatch.ram_record import discover_ram_record_dispatch_seeds
from retrolarium_disassembler.m68k.callbacks.word import discover_word_ram_callback_seeds
from retrolarium_disassembler.m68k.callbacks.relative_record import discover_relative_record_callback_seeds
from retrolarium_disassembler.m68k.records.cleared_pool_states import discover_cleared_pool_state_seeds
from retrolarium_disassembler.m68k.callbacks.absolute_ram import discover_absolute_ram_callback_seeds
from retrolarium_disassembler.m68k.records.finite import discover_finite_record_callback_seeds
from retrolarium_disassembler.m68k.dispatch.witness import make_dispatch_handler_validator
from retrolarium_disassembler.m68k.repair.probe_requests import M68kProbeRequests
from retrolarium_disassembler.m68k.repair.fallthrough import M68kFallthroughRepairs
from retrolarium_disassembler.megadrive.emit import EmitResult, MegaDriveEmitError, emit_project, _asm_instruction
from retrolarium_disassembler.megadrive.pointers import (
    detect_pointer_candidates,
    discover_dispatch_table_seeds,
    can_bootstrap_dispatch_seeds,
    write_pointer_report,
)
from retrolarium_disassembler.megadrive.symbols import generate_symbols, write_symbol_report
from retrolarium_disassembler.megadrive.z80 import (
    CrossCpuCopy,
    detect_z80_copies,
    fragment_z80_facts,
    group_z80_copies,
    z80_im1_handler_seed,
)
from retrolarium_disassembler.toolchain import toolchain_status
from retrolarium_disassembler.z80.dispatch import Z80DispatchTable, discover_z80_dispatch_tables


MAX_ABSTRACT_PASSES = 32


def _write_instructions(
    path: Path,
    input_sha256: str,
    facts: dict[int, InstructionFact],
    *,
    cpu_id: str,
    address_space: str,
) -> None:
    instructions = []
    for fact in (facts[offset] for offset in sorted(facts)):
        instructions.append(
            {
                "id": f"megadrive.{cpu_id}.{fact.cpu_address:06X}",
                "cpu_id": cpu_id,
                "address_space": address_space,
                "physical_offset": fact.physical_offset,
                "logical_address": fact.cpu_address,
                "length": fact.length,
                "bytes": fact.raw.hex(" ").upper(),
                "mnemonic": fact.mnemonic,
                "operands": fact.operands,
                "flows": [{"address_space": address_space, "logical_address": target} for target in fact.flows],
                "references": [
                    {
                        "address_space": address_space,
                        "logical_address": reference.address,
                        "type": reference.reference_type,
                        "operand_index": reference.operand_index,
                    }
                    for reference in fact.references
                ],
                "flow_type": fact.flow_type,
                "backend": {
                    "space": fact.backend_space,
                    "block": fact.backend_block,
                    "symbol": fact.backend_symbol,
                    "function": fact.backend_function,
                },
            }
        )
    document = {
        "schema": "retrolarium.instructions",
        "schema_version": 1,
        "platform": "megadrive",
        "input_sha256": input_sha256,
        "cpu_id": cpu_id,
        "address_space": address_space,
        "instructions": instructions,
    }
    path.write_text(
        json.dumps(document, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
        newline="\n",
    )


def _program_record(
    output: Path,
    program_root: Path,
    artifacts: GhidraArtifacts,
    instructions: Path,
    facts: dict[int, InstructionFact],
    *,
    cpu_id: str,
    address_space: str,
    byte_order: str,
    analysis_input: Path,
) -> dict[str, object]:
    report = json.loads(artifacts.report.read_text(encoding="utf-8"))

    def relative(path: Path) -> str:
        return path.relative_to(output).as_posix()

    return {
        "cpu_id": cpu_id,
        "address_space": address_space,
        "byte_order": byte_order,
        "language": report["language"],
        "compiler": report["compiler"],
        "analysis_input": relative(analysis_input),
        "analysis_input_sha256": sha256_file(analysis_input),
        "raw_facts": relative(artifacts.facts),
        "raw_facts_sha256": sha256_file(artifacts.facts),
        "instructions": relative(instructions),
        "instructions_sha256": sha256_file(instructions),
        "instruction_count": len(facts),
        "report": relative(artifacts.report),
        "report_sha256": sha256_file(artifacts.report),
        "artifact_root": relative(program_root),
    }


def _edge_record(copy: CrossCpuCopy, payload_path: str, *, target_cpu_id: str | None = None) -> dict[str, object]:
    return {
        "id": copy.edge_id,
        "schema_id": copy.schema_id,
        "kind": "memory_copy",
        "source": {
            "cpu_id": copy.source_cpu_id,
            "address_space": copy.source_space,
            "start": copy.source_start,
            "end": copy.source_end,
        },
        "target": {
            "cpu_id": target_cpu_id or copy.target_cpu_id,
            "address_space": copy.target_space,
            "start": copy.target_start,
            "end": copy.target_end,
        },
        "size": copy.size,
        "payload": payload_path,
        "payload_sha256": copy.payload_sha256,
        "evidence": [
            {
                "cpu_id": "m68k",
                "address_space": "m68k",
                "logical_address": address,
            }
            for address in copy.evidence_addresses
        ],
        "confidence": copy.confidence,
    }


class _PassProbeContext:
    """Share immutable probe inputs among validators in one decoder pass."""

    def __init__(self, image, trusted_facts, facts, artifacts):
        self.image, self.trusted_facts = image, trusted_facts
        self.facts, self.artifacts = facts, artifacts
        self._decoded = self._protected = self._z80_ranges = None

    @property
    def decoded(self):
        if self._decoded is None:
            probes = load_megadrive_ghidra_facts(self.artifacts.orphan_facts, self.image, speculative=True)
            self._decoded = {**probes, **self.facts}
        return self._decoded

    @property
    def z80_ranges(self):
        if self._z80_ranges is None:
            self._z80_ranges = tuple(
                (copy.source_start, copy.source_end + 1) for copy in detect_z80_copies(self.image, self.trusted_facts)
            )
        return self._z80_ranges

    @property
    def protected(self):
        if self._protected is None:
            self._protected = (
                tuple(
                    (p.physical_start, p.physical_end)
                    for p in detect_pointer_candidates(self.image, self.trusted_facts)
                    if p.status == "accepted"
                )
                + self.z80_ranges
            )
        return self._protected


def _discover_unused_code(
    image: MegaDriveImage,
    trusted_facts: dict[int, InstructionFact],
    facts: dict[int, InstructionFact],
    artifacts: GhidraArtifacts,
    context: _PassProbeContext | None = None,
) -> tuple[tuple[UnusedCodeCandidate, ...], tuple[dict[str, object], ...]]:
    context = context or _PassProbeContext(image, trusted_facts, facts, artifacts)
    return discover_validated_unused_candidates(
        image,
        trusted_facts,
        context.decoded,
        protected_ranges=context.protected,
        render_instruction=_asm_instruction,
    )


def _discover_packed_code(image, trusted_facts, facts, artifacts, context=None):
    context = context or _PassProbeContext(image, trusted_facts, facts, artifacts)
    return discover_packed_orphan_closure(
        image,
        trusted_facts,
        context.decoded,
        protected_ranges=context.protected,
        render_instruction=_asm_instruction,
    )


def _discover_fallthrough_repairs(
    repairs, image, trusted_facts, facts, artifacts, inline_data, planned_roots, decode_request, context=None
):
    context = context or _PassProbeContext(image, trusted_facts, facts, artifacts)
    origin = image.header.rom_start
    protected = tuple((origin + start, origin + end) for start, end in context.protected)
    protected += tuple((start, start + size) for start, size in inline_data.items())
    return repairs.discover(
        facts,
        trusted_facts,
        context.decoded,
        protected_ranges=protected,
        planned_roots=planned_roots,
        decode_request=decode_request,
    )


def _dispatch_handler_validator(image, trusted_facts, facts, artifacts, context=None, *, decode_request=None):
    # Most arrays already have a decoded handler or an adjacent bound.
    # Load and validate speculative facts only for a gapped unknown array.
    validator = None
    context = context or _PassProbeContext(image, trusted_facts, facts, artifacts)

    def validate(address):
        nonlocal validator
        if validator is None:
            validator = make_dispatch_handler_validator(
                image,
                trusted_facts,
                context.decoded,
                protected_ranges=context.protected,
                render_instruction=_asm_instruction,
                decode_request=decode_request,
            )
        accepted = validator(address)
        if not accepted and decode_request is not None:
            decode_request(address, address, "structural handler hypothesis")
        return accepted

    return validate


def _discover_cursor_callbacks(image, trusted_facts, facts, artifacts, context=None):
    context = context or _PassProbeContext(image, trusted_facts, facts, artifacts)
    origin = image.header.rom_start
    return discover_bytecode_cursor_seeds(
        image,
        facts,
        execution_facts=trusted_facts,
        protected_ranges=tuple((origin + start, origin + end) for start, end in context.protected),
        protected_stream_ranges=tuple((origin + start, origin + end) for start, end in context.z80_ranges),
    )


def _discover_tail_callbacks(image, trusted_facts, facts, artifacts, context=None):
    context = context or _PassProbeContext(image, trusted_facts, facts, artifacts)
    origin = image.header.rom_start
    return discover_tail_allocator_callback_seeds(
        image,
        facts,
        execution_facts=trusted_facts,
        protected_ranges=tuple((origin + start, origin + end) for start, end in context.protected),
    )


def _discover_relative_callbacks(
    image, trusted_facts, facts, artifacts, context=None, *, decode_request=None, inline_data=None
):
    context = context or _PassProbeContext(image, trusted_facts, facts, artifacts)
    origin = image.header.rom_start
    protected = tuple((origin + start, origin + end) for start, end in context.protected)
    protected += tuple((start, start + size) for start, size in (inline_data or {}).items())
    return discover_relative_record_callback_seeds(
        image,
        trusted_facts,
        context.decoded,
        protected_ranges=protected,
        protected_record_ranges=tuple((origin + start, origin + end) for start, end in context.z80_ranges),
        decode_request=decode_request,
    )


def _discover_cleared_states(image, trusted_facts, facts, artifacts, context=None, *, inline_data=None):
    context = context or _PassProbeContext(image, trusted_facts, facts, artifacts)
    origin = image.header.rom_start
    protected = context.protected + tuple(
        (start - origin, start - origin + size) for start, size in (inline_data or {}).items()
    )
    return discover_cleared_pool_state_seeds(
        image,
        trusted_facts,
        context.decoded,
        protected_ranges=protected,
        render_instruction=_asm_instruction,
    )


def _discover_absolute_callbacks(
    image, trusted_facts, facts, artifacts, context=None, *, decode_request=None, inline_data=None
):
    context = context or _PassProbeContext(image, trusted_facts, facts, artifacts)
    origin = image.header.rom_start
    protected = tuple((origin + start, origin + end) for start, end in context.protected)
    protected += tuple((start, start + size) for start, size in (inline_data or {}).items())
    return discover_absolute_ram_callback_seeds(
        image,
        trusted_facts,
        context.decoded,
        protected_ranges=protected,
        decode_request=decode_request,
    )


def _discover_finite_callbacks(
    image, trusted_facts, facts, artifacts, context=None, *, decode_request=None, inline_data=None
):
    context = context or _PassProbeContext(image, trusted_facts, facts, artifacts)
    origin = image.header.rom_start
    protected = tuple((origin + start, origin + end) for start, end in context.protected)
    protected += tuple((start, start + size) for start, size in (inline_data or {}).items())
    return discover_finite_record_callback_seeds(
        image,
        context.decoded,
        execution_facts=trusted_facts,
        protected_ranges=protected,
        forbidden_reads=tuple((origin + start, origin + end) for start, end in context.z80_ranges),
        render_instruction=_asm_instruction,
        decode_request=decode_request,
    )


def analyze_megadrive(rom: Path, output: Path, ghidra_home: Path) -> dict[str, object]:
    image = load_megadrive(rom)
    if image.header.rom_start:
        raise AnalysisError("Mega Drive analysis and emission require ROM start address zero")
    operand_prover = InlineOperandProver(image)
    toolchain_status(ghidra_home)
    output = output.resolve()
    program_root = output / "m68k"
    program_root.mkdir(parents=True, exist_ok=True)
    analysis_input = program_root / "analysis-input.bin"
    analysis_input.write_bytes(image.data)
    scripts = Path(__file__).resolve().parents[1] / "ghidra" / "scripts"
    seed_plan = program_root / "python-seeds.txt"
    probe_requests = M68kProbeRequests(image)
    probe_plan = program_root / "decode-probe-requests.tsv"
    probe_plan.write_text("", encoding="ascii")
    fallthrough_repairs = M68kFallthroughRepairs(image)
    repair_plan = program_root / "fallthrough-repairs.tsv"
    repair_plan.write_text("", encoding="ascii")
    seen_probe_facts = set()
    (program_root / "abstract-entrypoints.json").unlink(missing_ok=True)
    initial_seeds = discover_initial_decoder_seeds(image)
    planned_seeds = {seed.address for seed in initial_seeds}
    seed_evidence: dict[int, set[str]] = {}
    seed_kinds: dict[int, set[str]] = {}
    seed_confidence: dict[int, set[str]] = {}
    seed_sources: dict[int, set[int]] = {}
    for seed in initial_seeds:
        seed_evidence.setdefault(seed.address, set()).add(seed.evidence)
        seed_kinds.setdefault(seed.address, set()).add(seed.kind)
        seed_confidence.setdefault(seed.address, set()).add(seed.confidence)
        if seed.source_address is not None:
            seed_sources.setdefault(seed.address, set()).add(seed.source_address)
    seed_plan.write_text(
        "".join(f"{address:06X}\n" for address in sorted(planned_seeds)),
        encoding="ascii",
        newline="\n",
    )
    abstract_passes = []
    inline_data = {}
    returning_calls = {}
    return_plan = program_root / "normal-return-calls.txt"
    return_plan.unlink(missing_ok=True)
    unused_candidates: dict[int, UnusedCodeCandidate] = {}
    unused_rejections = ()
    converged = False
    for pass_index in range(MAX_ABSTRACT_PASSES):
        artifacts = run_megadrive_analysis(
            analysis_input,
            program_root,
            ghidra_home.resolve(),
            scripts,
            seed_plan=seed_plan,
            probe_orphans=True,
            probe_requests=probe_plan,
            fallthrough_repairs=repair_plan,
        )
        facts = load_megadrive_ghidra_facts(artifacts.facts, image)
        # Only rooted code is interpreted, so an indirect edge computed in an
        # unrooted backend island never becomes a trusted root.
        trusted = interpret_trusted_cfg(image, facts, entrypoints=planned_seeds)
        abstract_result = trusted.interpretation
        orphan_candidates = discover_packed_orphan_candidates(image, facts)
        # Dispatch sites must themselves be trusted code, never an island.
        trusted_facts = trusted.facts
        probe_requests.update_known(trusted_facts)
        previous_probe_requests = set(probe_requests.requests)
        probe_context = _PassProbeContext(image, trusted_facts, facts, artifacts)
        subroutine_calls = (
            *discover_inline_subroutine_calls(image, trusted_facts),
            *discover_inline_operand_calls(image, trusted_facts, prover=operand_prover),
        )
        subroutine_sites = {call.call_address for call in subroutine_calls}
        inline_calls = (*discover_inline_trap_calls(image, trusted_facts), *subroutine_calls)
        new_inline_data = {call.data_address for call in inline_calls} - inline_data.keys()
        for call in inline_calls:
            if call.data_address in inline_data and inline_data[call.data_address] != call.data_size:
                raise AnalysisError("conflicting proven inline argument sizes")
            inline_data[call.data_address] = call.data_size
        abstract_candidates = (
            *discover_ram_handler_candidates(image, trusted_facts),
            *discover_object_field_handler_candidates(image, trusted_facts),
        )
        # A backend-decoded island is still an orphan until it has a root.
        # Discover packed gaps in the trusted CFG as well as undecoded gaps.
        orphan_candidates = tuple(
            {
                candidate.address: candidate
                for candidate in (
                    *orphan_candidates,
                    *discover_packed_orphan_candidates(image, trusted_facts),
                )
            }.values()
        )
        orphan_candidates = tuple(
            {
                candidate.address: candidate
                for candidate in (
                    *orphan_candidates,
                    *_discover_packed_code(image, trusted_facts, facts, artifacts, probe_context),
                )
            }.values()
        )
        validated_unused, unused_rejections = _discover_unused_code(
            image, trusted_facts, facts, artifacts, probe_context
        )
        for candidate in validated_unused:
            unused_candidates.setdefault(candidate.address, candidate)
        handler_validator = _dispatch_handler_validator(
            image, trusted_facts, facts, artifacts, probe_context, decode_request=probe_requests.request
        )
        dispatch_seeds = list(
            discover_dispatch_table_seeds(
                image, trusted_facts, handler_validator=handler_validator, entrypoints=trusted.roots
            )
        )
        # Reaching definitions and interpreter models require an executed
        # consumer; backend islands cannot bootstrap these two recognizers.
        dispatch_seeds.extend(
            discover_reaching_word_dispatch_seeds(
                image, trusted_facts, entrypoints=trusted.roots, handler_validator=handler_validator
            )
        )
        dispatch_seeds.extend(_discover_cursor_callbacks(image, trusted_facts, facts, artifacts, probe_context))
        dispatch_seeds.extend(
            _discover_relative_callbacks(
                image,
                trusted_facts,
                facts,
                artifacts,
                probe_context,
                decode_request=probe_requests.request,
                inline_data=inline_data,
            )
        )
        dispatch_seeds.extend(
            _discover_cleared_states(image, trusted_facts, facts, artifacts, probe_context, inline_data=inline_data)
        )
        dispatch_seeds.extend(
            _discover_absolute_callbacks(
                image,
                trusted_facts,
                facts,
                artifacts,
                probe_context,
                decode_request=probe_requests.request,
                inline_data=inline_data,
            )
        )
        dispatch_seeds.extend(
            _discover_finite_callbacks(
                image,
                trusted_facts,
                facts,
                artifacts,
                probe_context,
                decode_request=probe_requests.request,
                inline_data=inline_data,
            )
        )
        dispatch_seeds.extend(discover_ram_record_dispatch_seeds(image, trusted_facts))
        dispatch_seeds.extend(discover_word_ram_callback_seeds(image, facts, execution_facts=trusted_facts))
        return_seeds = discover_returning_call_seeds(image, facts, trusted_facts, planned_roots=planned_seeds)
        dispatch_seeds.extend(return_seeds)
        dispatch_seeds.extend(discover_register_callback_seeds(image, facts, execution_facts=trusted_facts))
        new_return_calls = {seed.source_address for seed in return_seeds} - returning_calls.keys()
        returning_calls.update((seed.source_address, seed.address) for seed in return_seeds)
        for call in inline_calls:
            is_trap = call.call_address not in subroutine_sites
            prefix = "inline_trap" if is_trap else "inline_subroutine"
            for address, kind in ((call.continuation, prefix + "_continuation"), (call.target, prefix + "_target")):
                if address is None:
                    continue
                callback_evidence = (
                    "; inline pointer is stored in a bounded RAM array whose slots "
                    "are called by a matching counted loop"
                    if kind == "inline_trap_target" and call.data_size == 6
                    else ""
                )
                dispatch_seeds.append(
                    DecoderSeed(
                        address,
                        kind,
                        "proven",
                        f"{'TRAP' if is_trap else 'call'} at {call.call_address:06X}; handler {call.handler:06X} "
                        f"consumes {call.data_size} inline bytes and advances the saved return PC" + callback_evidence,
                        call.call_address,
                    )
                )
        dispatch_seeds.extend(discover_descriptor_ram_code_seeds(image, trusted_facts))
        dispatch_seeds.extend(discover_link_continuation_seeds(image, trusted_facts))
        # A structurally proven dispatcher can itself be an unreachable code
        # island. Bootstrap only strong tables from backend facts, then make
        # the dispatcher a planned root on the next decoder pass.
        raw_dispatch = discover_dispatch_table_seeds(
            image, facts, handler_validator=handler_validator, entrypoints=trusted.roots
        )
        # Unused object code can pass a callback to a decoded allocator. Its
        # ABI is structural proof, unlike an abstract edge from unknown state;
        # the field executor must already belong to the trusted CFG.
        dispatch_seeds.extend(discover_callback_abi_seeds(image, facts, execution_facts=trusted_facts))
        dispatch_seeds.extend(discover_constructor_record_seeds(image, facts, execution_facts=trusted_facts))
        dispatch_seeds.extend(_discover_tail_callbacks(image, trusted_facts, facts, artifacts, probe_context))
        decoded_starts = {fact.cpu_address for fact in facts.values()}
        trusted_starts = {fact.cpu_address for fact in trusted_facts.values()}
        by_dispatch: dict[int, list[DecoderSeed]] = {}
        for seed in raw_dispatch:
            if seed.source_address is not None:
                by_dispatch.setdefault(seed.source_address, []).append(seed)
        for site, table_seeds in by_dispatch.items():
            # Exact leaf, inline and PC-relative word readers prove execution
            # even before any of their handlers has been decoded.
            # Other backend table guesses still need existing code witnesses.
            if not can_bootstrap_dispatch_seeds(table_seeds, decoded_starts):
                continue
            dispatch_seeds.extend(table_seeds)
            if site not in trusted_starts:
                dispatch_seeds.append(
                    DecoderSeed(
                        address=site,
                        kind="indexed_dispatch_site",
                        confidence="high",
                        evidence=table_seeds[0].evidence,
                        source_address=site,
                    )
                )
        # A callback writer may sit in a backend-decoded island before its
        # caller has been reached. The terminal immediately before its ROM
        # target and the executed object slot prove a useful entrypoint. A
        # second proof links an allocator and executor through their RAM list;
        # that path must use rooted facts to avoid self-confirming an island.
        raw_callback_candidates = tuple(
            candidate
            for candidate in discover_object_field_handler_candidates(image, facts, execution_facts=trusted_facts)
            if candidate.confidence == "proven"
        )
        raw_callback_targets = {
            candidate.address for candidate in raw_callback_candidates if candidate.address not in planned_seeds
        }
        dispatch_targets = {seed.address for seed in dispatch_seeds if seed.address not in planned_seeds}
        # A target the backend already decoded may still sit in an untrusted
        # island. Plan every proven target the planned roots do not reach,
        # so it persists as a decoder seed and a trusted root.
        indirect_targets = {
            edge.target_address
            for edge in abstract_result.indirect_edges
            if edge.confidence == "proven"
            and edge.target_address not in trusted.entry_reached
            and edge.target_address not in planned_seeds
        }
        handler_targets = {
            candidate.address
            for candidate in abstract_candidates
            if candidate.confidence == "proven"
            and candidate.address not in trusted_starts
            and candidate.address not in planned_seeds
        }
        orphan_targets = {
            candidate.address
            for candidate in orphan_candidates
            if candidate.confidence == "high"
            and candidate.address not in trusted_starts
            and candidate.address not in planned_seeds
        }
        unused_targets = {candidate.address for candidate in validated_unused if candidate.address not in planned_seeds}
        # Proven inline operands are data even where a gap heuristic sees
        # an instruction-shaped word after the call.
        operand_bytes = {address for start, size in inline_data.items() for address in range(start, start + size)}
        discovered = sorted(
            (
                indirect_targets
                | handler_targets
                | orphan_targets
                | dispatch_targets
                | unused_targets
                | raw_callback_targets
            )
            - operand_bytes
        )
        for candidate in raw_callback_candidates:
            if candidate.address in discovered:
                seed_evidence.setdefault(candidate.address, set()).add(candidate.evidence)
                seed_kinds.setdefault(candidate.address, set()).add("structural_object_callback")
                seed_confidence.setdefault(candidate.address, set()).add(candidate.confidence)
                seed_sources.setdefault(candidate.address, set()).add(candidate.source_address)
        for candidate in validated_unused:
            if candidate.address in discovered:
                seed_evidence.setdefault(candidate.address, set()).add(candidate.evidence)
                seed_kinds.setdefault(candidate.address, set()).add("validated_unused_function")
                seed_confidence.setdefault(candidate.address, set()).add(candidate.confidence)
                seed_sources.setdefault(candidate.address, set()).add(candidate.preceding_address)
        for seed in dispatch_seeds:
            if seed.address in discovered:
                seed_evidence.setdefault(seed.address, set()).add(seed.evidence)
                seed_kinds.setdefault(seed.address, set()).add(seed.kind)
                seed_confidence.setdefault(seed.address, set()).add(seed.confidence)
                seed_sources.setdefault(seed.address, set()).add(seed.source_address)
        for edge in abstract_result.indirect_edges:
            if edge.target_address in discovered:
                seed_evidence.setdefault(edge.target_address, set()).add(edge.evidence)
                seed_kinds.setdefault(edge.target_address, set()).add("abstract_indirect_target")
                seed_confidence.setdefault(edge.target_address, set()).add(edge.confidence)
                seed_sources.setdefault(edge.target_address, set()).add(edge.source_address)
        for candidate in abstract_candidates:
            if candidate.address in discovered:
                seed_evidence.setdefault(candidate.address, set()).add(candidate.evidence)
                seed_kinds.setdefault(candidate.address, set()).add("ram_handler")
                seed_confidence.setdefault(candidate.address, set()).add(candidate.confidence)
                seed_sources.setdefault(candidate.address, set()).add(candidate.source_address)
        for candidate in orphan_candidates:
            if candidate.address in discovered:
                seed_evidence.setdefault(candidate.address, set()).add(candidate.evidence)
                seed_kinds.setdefault(candidate.address, set()).add("packed_orphan")
                seed_confidence.setdefault(candidate.address, set()).add(candidate.confidence)
                seed_sources.setdefault(candidate.address, set()).add(candidate.preceding_address)
        new_repairs = _discover_fallthrough_repairs(
            fallthrough_repairs,
            image,
            trusted_facts,
            facts,
            artifacts,
            inline_data,
            (planned_seeds | set(discovered)) - operand_bytes,
            probe_requests.request,
            probe_context,
        )
        repair_plan.write_text(fallthrough_repairs.plan_text(), encoding="ascii", newline="\n")
        (program_root / "fallthrough-repairs.json").write_text(
            json.dumps(
                {
                    "schema": "retrolarium.m68k.fallthrough-repairs",
                    "schema_version": 1,
                    "input_sha256": image.sha256,
                    "candidate_repair_complete": not fallthrough_repairs.deferred,
                    "repairs": [asdict(repair) for _, repair in sorted(fallthrough_repairs.repairs.items())],
                    "deferred_addresses": sorted(fallthrough_repairs.deferred),
                },
                indent=2,
            )
            + "\n",
            encoding="utf-8",
            newline="\n",
        )
        new_probe_requests = sorted(set(probe_requests.requests) - previous_probe_requests)
        probe_addresses = set(probe_context._decoded or ()) - set(facts)
        new_probe_fact_count = len(probe_addresses - seen_probe_facts)
        seen_probe_facts.update(probe_addresses)
        # Requests are consumed by the next backend pass, separately from roots.
        # New pseudo facts were already checked by this pass's strict validators.
        pass_converged = not (discovered or new_inline_data or new_return_calls or new_probe_requests or new_repairs)
        probe_plan.write_text(probe_requests.plan_text(), encoding="ascii", newline="\n")
        (program_root / "decode-probe-requests.json").write_text(
            json.dumps(
                {
                    "schema": "retrolarium.m68k.decode-probe-requests",
                    "schema_version": 1,
                    "input_sha256": image.sha256,
                    "candidate_probing_complete": not probe_requests.deferred,
                    "requests": [asdict(request) for _, request in sorted(probe_requests.requests.items())],
                    "deferred_addresses": sorted(probe_requests.deferred),
                },
                indent=2,
            )
            + "\n",
            encoding="utf-8",
            newline="\n",
        )
        abstract_passes.append(
            {
                "pass": pass_index + 1,
                "decoded_instruction_count": len(facts),
                "reached_instruction_count": len(abstract_result.reached_addresses),
                "new_seed_addresses": discovered,
                "new_inline_data_addresses": sorted(new_inline_data),
                "new_normal_return_calls": sorted(new_return_calls),
                "new_probe_request_addresses": new_probe_requests,
                "probe_request_count": len(probe_requests.requests),
                "deferred_probe_request_count": len(probe_requests.deferred),
                "new_probe_fact_count": new_probe_fact_count,
                "new_fallthrough_repair_addresses": [repair.address for repair in new_repairs],
                "fallthrough_repair_count": len(fallthrough_repairs.repairs),
                "deferred_fallthrough_repair_count": len(fallthrough_repairs.deferred),
                "new_seed_evidence": [
                    {
                        "address": address,
                        "evidence": sorted(seed_evidence[address]),
                    }
                    for address in discovered
                ],
            }
        )
        # Keep progress even when the safety limit or a later backend run fails.
        (program_root / "decoder-passes.json").write_text(
            json.dumps(
                {
                    "schema": "retrolarium.m68k.decoder-passes",
                    "schema_version": 1,
                    "input_sha256": image.sha256,
                    "converged": pass_converged,
                    "candidate_probing_complete": not probe_requests.deferred,
                    "candidate_repair_complete": not fallthrough_repairs.deferred,
                    "passes": abstract_passes,
                },
                indent=2,
            )
            + "\n",
            encoding="utf-8",
            newline="\n",
        )
        if pass_converged:
            converged = True
            break
        planned_seeds.update(discovered)
        planned_seeds -= operand_bytes
        seed_plan.write_text(
            "".join(f"DATA {address:06X} {inline_data[address]}\n" for address in sorted(inline_data))
            + "".join(f"{address:06X}\n" for address in sorted(planned_seeds)),
            encoding="ascii",
            newline="\n",
        )
        return_plan.write_text(
            "".join(f"{site:06X} {following:06X}\n" for site, following in sorted(returning_calls.items())),
            encoding="ascii",
            newline="\n",
        )
    if not converged:
        raise AnalysisError(f"M68K abstract analysis did not converge after {MAX_ABSTRACT_PASSES} decoder passes")
    unfiltered_facts = facts
    # Raw structural callbacks were planned in the loop, so at convergence
    # they are already seeds. They are reported, not added as extra roots.
    structural_callback_roots = {
        candidate.address
        for candidate in discover_object_field_handler_candidates(image, unfiltered_facts)
        if candidate.confidence == "proven"
    }
    # The final pass planned nothing new, so its trusted fixpoint is final.
    # Emit reuses exactly these persisted roots.
    facts = trusted.facts
    abstract_result = trusted.interpretation
    trusted_roots = trusted.roots
    discarded_backend_addresses = sorted(
        fact.cpu_address for offset, fact in unfiltered_facts.items() if offset not in facts
    )
    abstract_candidates = (
        *discover_ram_handler_candidates(image, facts),
        *discover_object_field_handler_candidates(image, facts),
    )
    orphan_candidates = discover_packed_orphan_candidates(image, facts)
    abstract_path = program_root / "abstract-analysis.json"
    unused_path = program_root / "unused-code.json"
    unused_path.write_text(
        json.dumps(
            {
                "schema": "retrolarium.m68k.unused-code",
                "schema_version": 1,
                "input_sha256": image.sha256,
                "runtime_status": "unknown",
                "search_scope": "gaps up to 2048 bytes after trusted terminal instructions",
                "accepted_candidates": [
                    {
                        **candidate.as_dict(),
                        "emitted_as_instructions": all(
                            address in facts and _asm_instruction(facts[address]) is not None
                            for address in candidate.instruction_addresses
                        ),
                        "known_callers_after_analysis": sorted(
                            fact.cpu_address
                            for fact in facts.values()
                            if not candidate.address <= fact.cpu_address < candidate.end
                            and any(candidate.address <= target < candidate.end for target in fact.flows)
                        ),
                    }
                    for candidate in sorted(unused_candidates.values(), key=lambda item: item.address)
                ],
                "rejected_gaps": list(unused_rejections),
            },
            indent=2,
        )
        + "\n",
        encoding="utf-8",
        newline="\n",
    )
    abstract_path.write_text(
        json.dumps(
            {
                "schema": "retrolarium.m68k.abstract-analysis",
                "schema_version": 1,
                "input_sha256": image.sha256,
                "converged": converged,
                "passes": abstract_passes,
                "decoder_seed_addresses": sorted(planned_seeds),
                "structural_callback_roots": sorted(structural_callback_roots),
                "trusted_root_addresses": sorted(trusted_roots),
                "discarded_backend_instruction_addresses": (discarded_backend_addresses),
                "decoder_seed_evidence": [
                    {
                        "address": address,
                        "kinds": sorted(seed_kinds.get(address, set())),
                        "confidence": sorted(seed_confidence.get(address, set())),
                        "source_addresses": sorted(seed_sources.get(address, set())),
                        "evidence": sorted(seed_evidence.get(address, set())),
                    }
                    for address in sorted(planned_seeds)
                ],
                "entrypoint_candidates": [
                    {
                        "address": candidate.address,
                        "source_address": candidate.source_address,
                        "storage_address": candidate.storage_address,
                        "confidence": candidate.confidence,
                        "evidence": candidate.evidence,
                        "already_disassembled": candidate.address in facts,
                    }
                    for candidate in abstract_candidates
                ],
                "orphan_candidates": [
                    {
                        "address": candidate.address,
                        "preceding_address": candidate.preceding_address,
                        "following_address": candidate.following_address,
                        "gap_size": candidate.gap_size,
                        "confidence": candidate.confidence,
                        "evidence": candidate.evidence,
                        "already_disassembled": candidate.address in facts,
                    }
                    for candidate in orphan_candidates
                ],
                "control_flow": {
                    "reached_instruction_count": len(abstract_result.reached_addresses),
                    "state_updates": abstract_result.state_updates,
                    "widened_addresses": list(abstract_result.widened_addresses),
                    "unresolved_indirect_addresses": list(abstract_result.unresolved_indirect_addresses),
                    "indirect_edges": [
                        {
                            "source_address": edge.source_address,
                            "target_address": edge.target_address,
                            "mnemonic": edge.mnemonic,
                            "evidence": edge.evidence,
                            "confidence": edge.confidence,
                            "target_already_disassembled": (edge.target_address in facts),
                        }
                        for edge in abstract_result.indirect_edges
                    ],
                    "conditional_branches": {
                        "true": sum(decision.outcome.value == "true" for decision in abstract_result.branch_decisions),
                        "false": sum(
                            decision.outcome.value == "false" for decision in abstract_result.branch_decisions
                        ),
                        "unknown": sum(
                            decision.outcome.value == "unknown" for decision in abstract_result.branch_decisions
                        ),
                        "decisions": [
                            {
                                "source_address": decision.source_address,
                                "target_address": decision.target_address,
                                "fallthrough_address": (decision.fallthrough_address),
                                "condition": decision.condition,
                                "outcome": decision.outcome.value,
                            }
                            for decision in abstract_result.branch_decisions
                        ],
                    },
                },
            },
            indent=2,
            sort_keys=True,
        )
        + "\n",
        encoding="utf-8",
        newline="\n",
    )
    instructions = program_root / "instructions.json"
    _write_instructions(
        instructions,
        image.sha256,
        facts,
        cpu_id="m68k",
        address_space="m68k",
    )
    pointer_candidates = detect_pointer_candidates(image, facts)
    pointers_path = output / "pointers.json"
    write_pointer_report(pointers_path, image, pointer_candidates)
    programs = [
        _program_record(
            output,
            program_root,
            artifacts,
            instructions,
            facts,
            cpu_id="m68k",
            address_space="m68k",
            byte_order="big",
            analysis_input=analysis_input,
        )
    ]
    programs[0]["abstract_analysis"] = abstract_path.relative_to(output).as_posix()
    programs[0]["abstract_analysis_sha256"] = sha256_file(abstract_path)
    programs[0]["unused_code"] = unused_path.relative_to(output).as_posix()
    programs[0]["unused_code_sha256"] = sha256_file(unused_path)
    if artifacts.orphan_facts is not None:
        programs[0]["unused_probe_facts"] = artifacts.orphan_facts.relative_to(output).as_posix()
        programs[0]["unused_probe_facts_sha256"] = sha256_file(artifacts.orphan_facts)
    programs[0]["abstract_entrypoint_candidates"] = len(abstract_candidates)
    programs[0]["abstract_orphan_candidates"] = len(orphan_candidates)
    programs[0]["abstract_decoder_seed_count"] = len(planned_seeds)
    if seed_plan.is_file():
        programs[0]["abstract_decoder_seeds"] = seed_plan.relative_to(output).as_posix()
        programs[0]["abstract_decoder_seeds_sha256"] = sha256_file(seed_plan)
    edges = []
    z80_symbol_programs = []
    copies = detect_z80_copies(image, facts)
    for index, logical in enumerate(group_z80_copies(copies)):
        z80_root = output / "z80" / f"program{index:02d}"
        z80_root.mkdir(parents=True, exist_ok=True)
        payload = logical.payload(image)
        base_address = logical.target_start
        z80_input = z80_root / "analysis-input.bin"
        z80_input.write_bytes(payload)
        z80_artifacts = run_z80_analysis(
            z80_input,
            z80_root,
            ghidra_home.resolve(),
            scripts,
            base_address=base_address,
        )
        z80_facts = load_z80_ghidra_facts(z80_artifacts.facts, payload, base_address=base_address)
        dispatch_by_start = {}
        for iteration in range(5):
            discovered = discover_z80_dispatch_tables(payload, z80_facts, base_address=base_address)
            fresh = []
            for table in discovered:
                previous = dispatch_by_start.get(table.logical_start)
                if previous is None:
                    fresh.append(table)
                elif previous != table:
                    # New decoding may only tighten a table or reveal more
                    # sites sharing it; any other change is a contradiction.
                    if (
                        table.lookup_address != previous.lookup_address
                        or previous.targets[: len(table.targets)] != table.targets
                    ):
                        raise AnalysisError(f"Z80 dispatch table changed at 0x{table.logical_start:04X}")
                    fresh.append(table)
            if not fresh:
                break
            if iteration == 4:
                raise AnalysisError("Z80 dispatch analysis did not converge")
            dispatch_by_start.update((table.logical_start, table) for table in fresh)
            dispatch_tables = tuple(dispatch_by_start[address] for address in sorted(dispatch_by_start))
            z80_seed_plan = z80_root / "dispatch-seeds.txt"
            plan_lines = [
                f"T {table.logical_start - base_address:04X} {table.logical_end - base_address:04X}"
                for table in dispatch_tables
            ]
            seeds = {target for table in dispatch_tables for target in table.targets}
            im1_handler = z80_im1_handler_seed(z80_facts, base_address, logical.size)
            if im1_handler is not None and not any(
                table.logical_start <= im1_handler < table.logical_end for table in dispatch_tables
            ):
                seeds.add(im1_handler)
            plan_lines.extend(f"S {target - base_address:04X}" for target in sorted(seeds))
            z80_seed_plan.write_text("\n".join(plan_lines) + "\n", encoding="ascii", newline="\n")
            z80_artifacts = run_z80_analysis(
                z80_input,
                z80_root,
                ghidra_home.resolve(),
                scripts,
                base_address=base_address,
                seed_plan=z80_seed_plan,
            )
            z80_facts = load_z80_ghidra_facts(z80_artifacts.facts, payload, base_address=base_address)
            for table in dispatch_tables:
                if any(
                    fact.cpu_address < table.logical_end and fact.cpu_address + fact.length > table.logical_start
                    for fact in z80_facts.values()
                ):
                    raise AnalysisError(
                        f"Z80 decoder ignored proven word table 0x{table.logical_start:04X}..0x{table.logical_end:04X}"
                    )
        dispatch_tables = tuple(dispatch_by_start[address] for address in sorted(dispatch_by_start))
        dispatch_path = z80_root / "dispatch-tables.json"
        dispatch_path.write_text(
            json.dumps(
                {
                    "schema": "retrolarium.z80.dispatch-tables",
                    "schema_version": 1,
                    "input_sha256": sha256_file(z80_input),
                    "tables": [
                        {
                            "logical_start": table.logical_start,
                            "logical_end": table.logical_end,
                            "dispatch_address": table.dispatch_address,
                            "dispatch_addresses": list(table.dispatch_addresses or (table.dispatch_address,)),
                            "lookup_address": table.lookup_address,
                            "targets": list(table.targets),
                        }
                        for table in dispatch_tables
                    ],
                },
                indent=2,
                sort_keys=True,
            )
            + "\n",
            encoding="utf-8",
            newline="\n",
        )
        z80_instructions = z80_root / "instructions.json"
        cpu_id = f"z80.{index:02d}"
        _write_instructions(
            z80_instructions,
            image.sha256,
            z80_facts,
            cpu_id=cpu_id,
            address_space="z80",
        )
        program = _program_record(
            output,
            z80_root,
            z80_artifacts,
            z80_instructions,
            z80_facts,
            cpu_id=cpu_id,
            address_space="z80",
            byte_order="little",
            analysis_input=z80_input,
        )
        program["derived_from"] = [copy.edge_id for copy in logical.fragments]
        program["dispatch_tables"] = dispatch_path.relative_to(output).as_posix()
        program["dispatch_tables_sha256"] = sha256_file(dispatch_path)
        programs.append(program)
        z80_symbol_programs.append((cpu_id, base_address, z80_facts))
        for fragment_index, copy in enumerate(logical.fragments):
            fragment_path = z80_root / f"fragment{fragment_index:02d}.bin"
            fragment_path.write_bytes(
                logical.payload(image)[copy.target_start - base_address : copy.target_end - base_address + 1]
            )
            edges.append(
                _edge_record(
                    copy,
                    fragment_path.relative_to(output).as_posix(),
                    target_cpu_id=cpu_id,
                )
            )

    evidence = {
        "schema": "retrolarium.cross-cpu-evidence",
        "schema_version": 1,
        "platform": "megadrive",
        "input_sha256": image.sha256,
        "edges": edges,
    }
    evidence_path = output / "cross-cpu-evidence.json"
    evidence_path.write_text(
        json.dumps(evidence, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
        newline="\n",
    )
    symbols = generate_symbols(image, facts, pointer_candidates, tuple(z80_symbol_programs))
    symbols_path = output / "symbols.json"
    write_symbol_report(symbols_path, image, symbols)
    manifest: dict[str, object] = {
        "schema": "retrolarium.megadrive.analysis",
        "schema_version": 1,
        "task": "megadrive.analyze",
        "input": {
            "sha256": image.sha256,
            "size": len(image.data),
            "format": "megadrive-cartridge",
        },
        "programs": programs,
        "pointers": {
            "path": "pointers.json",
            "sha256": sha256_file(pointers_path),
            "candidate_count": len(pointer_candidates),
            "accepted_count": sum(candidate.status == "accepted" for candidate in pointer_candidates),
        },
        "symbols": {
            "path": "symbols.json",
            "sha256": sha256_file(symbols_path),
            "count": len(symbols),
        },
        "cross_cpu_evidence": {
            "path": "cross-cpu-evidence.json",
            "sha256": sha256_file(evidence_path),
            "edge_count": len(edges),
        },
    }
    manifest_path = output / "analysis.json"
    manifest_path.write_text(
        json.dumps(manifest, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
        newline="\n",
    )
    return manifest


def analyze_m68k(rom: Path, output: Path, ghidra_home: Path) -> dict[str, object]:
    """Compatibility name for the complete multi-program analysis pipeline."""
    return analyze_megadrive(rom, output, ghidra_home)


def _container_script(z80_builds: Sequence[Mapping[str, str]]) -> str:
    """The whole build in one shell line: each Z80 program assembled into the
    binary the 68000 source includes (the ROM's bytes put there by the
    emitter are removed first, so a Z80 program that does not assemble fails
    the build), then the 68000 source."""
    steps = ["mkdir -p build"]
    for index, item in enumerate(z80_builds):
        steps += [
            f"rm -f {item['object']} {item['output']}",
            f"asl -xx -n -q -A -L -U -i . -o {item['object']} {item['source']}",
            f"p2bin {item['object']} {item['output']} -p=FF",
            # A sliced BINCLUDE or fully shared program can
            # otherwise hide extra output beyond the declared ROM span.
            f"""test "$(wc -c < {item["output"]})" -eq {int(item["rom_size"])}""",
        ]
        for previous in z80_builds[:index]:
            start, other = int(item["rom_offset"]), int(previous["rom_offset"])
            left = max(start, other)
            right = min(start + int(item["rom_size"]), other + int(previous["rom_size"]))
            if left < right:
                steps.append(
                    f"cmp -n {right - left} {previous['output']} {item['output']} {left - other} {left - start}"
                )
    steps += ["asl -xx -n -q -A -L -U -i . -o build/main.p src/main.s", "p2bin build/main.p rebuilt.bin -p=FF"]
    return " && ".join(steps)


def _build_emitted_project(project: Path, container: str, z80_builds: Sequence[Mapping[str, str]] = ()) -> Path:
    project = project.resolve()
    returncode = run_container_build(container, project, ["sh", "-c", _container_script(z80_builds)])
    if returncode:
        raise MegaDriveEmitError(f"ASL container build failed with exit code {returncode}")
    rebuilt = project / "rebuilt.bin"
    if not rebuilt.is_file():
        raise MegaDriveEmitError(f"expected rebuilt ROM was not produced: {rebuilt}")
    return rebuilt


def _load_z80_dispatch_tables(path: Path) -> tuple[Z80DispatchTable, ...]:
    if not path.is_file():
        return ()
    document = json.loads(path.read_text(encoding="utf-8"))
    return tuple(
        Z80DispatchTable(
            logical_start=table["logical_start"],
            logical_end=table["logical_end"],
            dispatch_address=table["dispatch_address"],
            lookup_address=table["lookup_address"],
            targets=tuple(table["targets"]),
            dispatch_addresses=tuple(table.get("dispatch_addresses", ())),
        )
        for table in document["tables"]
    )


def _emitted_assets(result: EmitResult) -> dict[str, object]:
    return {
        "schema": "retrolarium.assets",
        "schema_version": 1,
        "items": [{**item, "path": f"generated/{item['path']}"} for item in result.assets],
    }


def disassemble_megadrive(
    rom: Path,
    output: Path,
    ghidra_home: Path,
    *,
    build_container: str | None = None,
) -> dict[str, object]:
    rom = rom.resolve()
    output = output.resolve()
    analysis_root = output / "analysis"
    analyze_megadrive(rom, analysis_root, ghidra_home)
    return emit_analyzed_megadrive(rom, output, build_container=build_container)


def _trusted_emit_facts(
    image: MegaDriveImage,
    raw_facts: dict[int, InstructionFact],
    abstract_analysis: dict[str, object],
    analysed_addresses: set[int],
) -> dict[int, InstructionFact]:
    """Select the M68K facts analysis trusted, from its persisted roots.

    ``analysed_addresses`` are the instruction starts analysis wrote to its
    hash-checked instructions artifact. Caches written before the root set
    was persisted fall back to exactly those instructions.
    """
    roots = abstract_analysis.get("trusted_root_addresses")
    if roots is None:
        retained = {offset: fact for offset, fact in raw_facts.items() if fact.cpu_address in analysed_addresses}
    else:
        retained = retain_trusted_instruction_facts(image, raw_facts, additional_entrypoints=set(roots))
    if {fact.cpu_address for fact in retained.values()} != analysed_addresses:
        raise MegaDriveEmitError("cached trusted roots do not reproduce the analysed instructions")
    return retained


def _validate_z80_cache(image, copies, analysis, evidence):
    """Emission must use the same logical images that the decoder analysed."""
    groups = group_z80_copies(copies)
    expected_edges = []
    expected_programs = []
    for index, logical in enumerate(groups):
        cpu = f"z80.{index:02d}"
        expected_programs.append(
            (cpu, tuple(copy.edge_id for copy in logical.fragments), hashlib.sha256(logical.payload(image)).hexdigest())
        )
        expected_edges.extend(_edge_record(copy, "", target_cpu_id=cpu) for copy in logical.fragments)
    fields = ("id", "source", "target", "size", "payload_sha256")

    def edges(records):
        if not isinstance(records, list) or not all(isinstance(item, dict) for item in records):
            raise MegaDriveEmitError("Incomplete cached Z80 evidence. Run analysis again.")
        return sorted((json.dumps({key: item.get(key) for key in fields}, sort_keys=True) for item in records))

    actual_programs = []
    for program in analysis["programs"]:
        if program.get("address_space") == "z80" or str(program.get("cpu_id", "")).startswith("z80"):
            derived = program.get("derived_from")
            if isinstance(derived, str):
                derived = [derived]
            if not isinstance(derived, list) or not all(isinstance(item, str) for item in derived):
                raise MegaDriveEmitError("Incomplete cached Z80 derivation. Run analysis again.")
            actual_programs.append((program["cpu_id"], tuple(derived), program.get("analysis_input_sha256")))
    if edges(evidence.get("edges")) != edges(expected_edges) or sorted(actual_programs) != sorted(expected_programs):
        raise MegaDriveEmitError("Z80 copy analysis changed. Run analysis again before emitting sources.")


def emit_analyzed_megadrive(
    rom: Path,
    output: Path,
    *,
    build_container: str | None = None,
) -> dict[str, object]:
    """Regenerate sources from immutable ROM facts without running the decoder."""
    rom = rom.resolve()
    output = output.resolve()
    image = load_megadrive(rom)
    if image.header.rom_start:
        raise AnalysisError("Mega Drive analysis and emission require ROM start address zero")
    analysis_root = output / "analysis"
    try:
        analysis = json.loads((analysis_root / "analysis.json").read_text(encoding="utf-8"))
    except (OSError, ValueError) as error:
        raise MegaDriveEmitError("Cannot read cached analysis. Run analysis again.") from error
    if (
        not isinstance(analysis, dict)
        or not isinstance(analysis.get("input"), dict)
        or not isinstance(analysis.get("programs"), list)
        or not all(isinstance(item, dict) for item in analysis["programs"])
    ):
        raise MegaDriveEmitError("Incomplete cached analysis. Run analysis again.")
    if (
        analysis.get("schema") != "retrolarium.megadrive.analysis"
        or analysis.get("input", {}).get("sha256") != image.sha256
        or analysis["input"].get("size") != len(image.data)
    ):
        raise MegaDriveEmitError("cached analysis belongs to a different ROM")

    # The facts and seed plan determine what is emitted. Check their provenance
    # before reusing a cache; imported facts also validate every byte against ROM.
    def check(path_key: str, relative: object, digest: object) -> None:
        artifact = (analysis_root / str(relative)).resolve()
        if not artifact.is_relative_to(analysis_root) or not artifact.is_file() or sha256_file(artifact) != digest:
            raise MegaDriveEmitError(f"cached analysis artifact changed: {path_key}")

    for record in [analysis, *analysis["programs"]]:
        for key, value in record.items():
            # Flat "<name>" + "<name>_sha256" pairs, and nested
            # {"path", "sha256"} records (pointers, symbols, evidence).
            if key.endswith("_sha256") and key.removesuffix("_sha256") in record:
                check(key.removesuffix("_sha256"), record[key.removesuffix("_sha256")], value)
            elif isinstance(value, dict) and isinstance(value.get("path"), str) and "sha256" in value:
                check(key, value["path"], value["sha256"])

    m68k_program = next((program for program in analysis["programs"] if program.get("cpu_id") == "m68k"), None)
    if (
        m68k_program is None
        or not isinstance(m68k_program.get("instructions"), str)
        or not m68k_program["instructions"].strip()
    ):
        raise MegaDriveEmitError("Incomplete cached analysis. Run analysis again.")
    m68k_facts = load_megadrive_ghidra_facts(analysis_root / "m68k" / "instructions.tsv", image)
    abstract_analysis = json.loads((analysis_root / "m68k" / "abstract-analysis.json").read_text(encoding="utf-8"))
    analysed_instructions = json.loads((analysis_root / m68k_program["instructions"]).read_text(encoding="utf-8"))
    m68k_facts = _trusted_emit_facts(
        image,
        m68k_facts,
        abstract_analysis,
        {item["logical_address"] for item in analysed_instructions["instructions"]},
    )
    pointers = detect_pointer_candidates(image, m68k_facts)
    copies = detect_z80_copies(image, m68k_facts)
    try:
        evidence = json.loads((analysis_root / "cross-cpu-evidence.json").read_text(encoding="utf-8"))
        if not isinstance(evidence, dict):
            raise ValueError("Expected an object")
    except (OSError, ValueError) as error:
        raise MegaDriveEmitError("Cannot read cached Z80 evidence. Run analysis again.") from error
    _validate_z80_cache(image, copies, analysis, evidence)
    z80_programs = []
    symbol_programs = []
    z80_dispatch_tables = []
    z80_by_edge = {}
    for index, logical in enumerate(group_z80_copies(copies)):
        payload = logical.payload(image)
        program_root = analysis_root / "z80" / f"program{index:02d}"
        facts = load_z80_ghidra_facts(
            program_root / "instructions.tsv",
            payload,
            base_address=logical.target_start,
        )
        symbol_programs.append((f"z80.{index:02d}", logical.target_start, facts))
        tables = _load_z80_dispatch_tables(program_root / "dispatch-tables.json")
        for copy in logical.fragments:
            fragment_facts = fragment_z80_facts(logical, facts, copy)
            fragment_tables = tuple(
                table
                for table in tables
                if copy.target_start <= table.logical_start and table.logical_end <= copy.target_end + 1
            )
            z80_by_edge[copy.edge_id] = (f"z80.{index:02d}", fragment_facts, fragment_tables)
    for index, copy in enumerate(copies):
        cpu_id, facts, tables = z80_by_edge[copy.edge_id]
        z80_programs.append((cpu_id, copy.target_start, facts))
        z80_dispatch_tables.append(tables)
    symbols = generate_symbols(image, m68k_facts, pointers, tuple(symbol_programs))
    # The manifest names the pointers and symbols of the sources emitted now,
    # which a newer disassembler may find differently from the analysis's.
    write_pointer_report(analysis_root / "emitted-pointers.json", image, pointers)
    write_symbol_report(analysis_root / "emitted-symbols.json", image, symbols)
    generated = output / "generated"
    emitted = emit_project(
        generated,
        image,
        m68k_facts,
        pointers,
        symbols,
        copies,
        tuple(z80_programs),
        tuple(z80_dispatch_tables),
    )

    verification: dict[str, object] = {"status": "not-run"}
    if build_container is not None:
        rebuilt = _build_emitted_project(generated, build_container, emitted.z80_builds)
        from retrolarium_disassembler.verify import verify_exact

        verification = verify_exact(rom, rebuilt)
        verification["checksum_status"] = load_megadrive(rebuilt).checksum_status

    image_record = image_manifest(image)
    # Host input paths are provenance for the inspect command, not part of the
    # portable project contract.
    image_record.pop("source", None)
    manifest: dict[str, object] = {
        "schema": "retrolarium.megadrive.disassembly",
        "schema_version": 1,
        "task": "megadrive.disassemble",
        "mode": "blind",
        "input": image_record,
        "analysis": {
            "path": "analysis/analysis.json",
            "sha256": sha256_file(analysis_root / "analysis.json"),
            "program_count": len(analysis["programs"]),
        },
        "pointers": {
            "path": "analysis/emitted-pointers.json",
            "sha256": sha256_file(analysis_root / "emitted-pointers.json"),
        },
        "symbols": {
            "path": "analysis/emitted-symbols.json",
            "sha256": sha256_file(analysis_root / "emitted-symbols.json"),
        },
        "cross_cpu_evidence": {
            "path": "analysis/cross-cpu-evidence.json",
            "sha256": sha256_file(analysis_root / "cross-cpu-evidence.json"),
        },
        "assets": _emitted_assets(emitted),
        "source": {
            "dialect": "asl-exact-first",
            "directory": "generated",
            "units": [f"generated/{unit}" for unit in emitted.source_units],
            "coverage": {
                "rom_bytes": len(image.data),
                "vector_bytes": 0x100,
                "instruction_bytes": emitted.instruction_bytes,
                "symbolic_instruction_bytes": emitted.symbolic_instruction_bytes,
                "pointer_bytes": emitted.pointer_bytes,
                "asset_bytes": emitted.asset_bytes,
                "raw_bytes": emitted.raw_bytes,
                "padding_bytes": emitted.padding_bytes,
            },
            # Mnemonics count as verified only once ASL reproduced the ROM.
            "instruction_encoding": (
                "verified-mnemonics-with-exact-byte-fallback"
                if verification.get("status") == "exact"
                else "unverified-mnemonics-with-exact-byte-fallback"
            ),
        },
        "operations": {
            "build": {
                "id": "retrolarium.project.build",
                "runner": "docker" if build_container else "retrolarium-kit",
                "toolchain_suite": "megadrive",
                "recipe": "asl-p2bin-v1",
                "default_container": build_container,
                "project_directory": "generated",
                "source": "src/main.s",
                "object": "build/main.p",
                # The kit's own toolchain assembles the Z80 programs first; a
                # container's argv does all of it, as the kit runs it.
                "z80_prebuild": [] if build_container else list(emitted.z80_builds),
                **({"argv": ["sh", "-c", _container_script(emitted.z80_builds)]} if build_container else {}),
                "output": "generated/rebuilt.bin",
            },
            "verify": {
                "id": "retrolarium.project.verify",
                "artifact": "generated/rebuilt.bin",
                "expected_size": len(image.data),
                "expected_sha256": image.sha256,
            },
            "launch": {
                "id": "retrolarium.project.launch",
                "platform": "megadrive",
                "artifact": "generated/rebuilt.bin",
                "default_machine": "genesis",
                "supported_machines": ["genesis", "megadriv"],
                "supported_modes": ["interactive-plan", "smoke"],
            },
        },
        "verification": verification,
    }
    output.mkdir(parents=True, exist_ok=True)
    # An invalid manifest is not written, and an earlier one stays whole.
    validate_megadrive_disassembly_manifest(manifest, output)
    write_json_atomic(output / "retrolarium-project.json", manifest)
    return manifest
