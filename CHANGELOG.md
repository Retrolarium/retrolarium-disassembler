# Changelog

## Unreleased

- Use the Kit revision with complete license metadata in its CRT test fixtures.

- Require cached Z80 programs and copy evidence to match the current derivation
  before regenerating sources.

- Treat Scc byte writes as register changes when establishing Z80 copy lengths.

- Align package dependencies with the coordinated Core revision and the Kit
  dependency correction.

- Require uninterrupted 68000 setup and loop instructions before reporting a
  proven byte copy into Z80 RAM, including calls to shared copy routines.

- Select built-assembler and real Ghidra integrations separately from
  self-contained Python tests.

- Isolate QuackShot restoration attempts, retain successful receipts, and
  replace Sega CD extractions only after complete preparation.

- Reject unknown or empty corpus selections and record every contributing Z80
  listing with its own hash.

- Keep fixture source line endings stable, document upstream fetching, and clean
  read-only clone objects on Windows without hiding the original error.

- Prune impossible SNES carry branches and keep undocumented Z80 shifts as
  literal bytes for the pinned assembler.

- Discard indirect dispatch proofs after memory mutations and preserve SNES
  accumulator facts across memory-only operations.

- Compare current Z80 analysis programs and phased listings at their logical
  addresses. Keep synthetic fixture outputs owned by the Linux caller.

- Preserve NES branch offsets across mirrors and check Mega Drive Z80 copy
  counts and complete program sizes in container builds.

- Link HiROM segments at canonical CPU addresses and keep conflicting
  instruction aliases as raw bytes.

- Require an ordered Z80 copy loop before using a Mega Drive caller's byte
  count.

- Keep the selected game profile with a Studio preset so later Kit processes can
  rebuild it outside the game repository.

- Force fresh ca65 builds, keep mirrored NES branches relative and track bank
  crossings and stack writes in SNES analysis.

- Preserve 68000 address and division semantics, check Z80 setup paths and
  convergence, and use current emission reports.

- Check shared ROM bytes after assembling overlapping Z80 programs so a
  conflicting edit stops the build.

- Check the installed NES loader implementation and report installed and
  expected versions separately.

- Report the tables emitted by NES and SNES projects. Keep unproven indexed
  words and truncated pointer windows numeric.

- Keep NES analysis separate from projects, preserve mirrored SNES bytes and
  discard unsupported register and branch assumptions in static analysis.

- Bound dispatch tables by their handlers, track DBF writes and condition flags,
  and resolve Z80 symbols across copy fragments. Reject unsupported nonzero Mega
  Drive origins before analysis or emission and respect disabled preset builds.

- Keep SNES branch bytes across mirrors and track copier headers as build
  inputs. Ignore reserved vectors, stop at calls to closed loops and report
  unresolved returns.

- Match NES dispatch pairs to the vector or return stack that consumes them.
  Keep unresolved SNES exits visible and separate adjacent and overlapping
  pointer tables.

- Separate uploads with different lengths. Preserve NES dispatch table
  boundaries and invalidate condition codes after 68000 memory writes. Use the
  shared Core project schema when loading manifests.

- Recompute SNES call effects and diagnostics after state changes. Handle large
  sets of joins, block moves and repeated targets in pointer tables.

## 0.5.1 — 2026-12-09

- Align the immutable Core dependency with the coordinated Kit and Studio pin,
  including host detection for 32-bit Windows tool payloads.

- Validate JDK availability before downloads; run Ghidra without interactive
  stdin and report actionable installation errors.

- Ship verified MIT processor-language source bundles without upstream ROMs,
  loaders or build wrappers. Bound downloads by their pinned sizes.

- Find Core in renamed source archives, explain missing dependencies, and pin
  Core's Git source. Clarify installation, verification and Docker requirements.

- Include fixture-maintenance regressions in normal CI. Keep launcher cleanup
  and Python tests portable across Windows and Linux.

- Improve abstract arithmetic soundness, 68000 range alignment, Z80 output and
  conservative SNES control-flow handling; guard generated output directories.

## 0.5.0

Tagged baseline:
[v0.5.0](https://github.com/Retrolarium/retrolarium-disassembler/tree/v0.5.0).
