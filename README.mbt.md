# moondump

A Windows crash-dump (minidump, `.dmp`) parser library and command-line tool, written in MoonBit.

The intended use case is malware-sample triage and crash-site inspection: without Windows,
WinDbg, or DbgHelp, it reads a `.dmp` into structure — the stream directory, module list,
threads and their CONTEXT, the exception record, memory reads, a stack walk, Breakpad `.sym`
symbolization, native x64 PE unwind metadata, and WER's long-tail extension streams. The same parsed data can also be handed
over as a machine-readable JSON document (`schema: "moondump/v1"`).

- Format sources: Microsoft `MINIDUMP_HEADER` / `MINIDUMP_STREAM_TYPE` (`minidumpapiset.h`),
  Google Crashpad `minidump_file_format.md`, Breakpad `minidump_format.h`.
- Behavioral reference: `rust-minidump` (MIT). Every offset and field was written against the
  local Windows SDK header, one by one — nothing from memory.
- Unwind semantics: Breakpad `docs/symbol_files.md`, `cfi_frame_info.cc`,
  `postfix_evaluator-inl.h`, and `stackwalker_x86.cc`.
- License: Apache-2.0. The MIT/BSD-3 statements for the test corpus are in `testdata/README.md`.

## Installation

Requires `moonc >= 1.0.0-rc1`. Install the [MoonBit toolchain](https://www.moonbitlang.com/download/),
clone this repository, then run `moon update`, `moon check --deny-warn`, and `moon build`.
The default wasm backend runs the examples below. Native builds also need a C compiler
and OpenSSL development headers on Linux (Visual Studio C++ Build Tools on Windows).
To use the library in another module, run `moon add aicongli-829/moondump` and import
`"aicongli-829/moondump"` in that package's `moon.pkg`.

## Usage

```bash
moon run cmd/main -- testdata/test.dmp                    # full text report
moon run cmd/main -- testdata/test.dmp --symbols ./sym    # symbolize from *.sym in a directory
moon run cmd/main -- crash.dmp --image app.exe --no-scan  # exact x64 PE binary unwind
moon run cmd/main -- testdata/test.dmp --json             # JSON document only
moon run examples -- testdata/test.dmp                    # minimal library-usage example
```

| Flag | Effect |
| --- | --- |
| `--symbols <dir>` | Recursively collect `*.sym` files for symbolization and deterministic `STACK CFI`/`STACK WIN` unwinding; may be given multiple times |
| `--image <path>` | Load an exact RSDS-matched AMD64 EXE/DLL for native `.pdata/.xdata` unwinding; repeat for calls across modules |
| `--max-frames <n>` | Walk at most n frames per stack (excluding the context frame), default 64 |
| `--no-scan` | Disable stack-window scanning; deterministic x64 `UNWIND_INFO`, `.sym` CFI/WIN, and frame-pointer fallback remain active |
| `--all-stacks` | Walk the stack of every thread; default is the crash thread plus the first 8 |
| `--json` | Emit the machine-readable JSON report (`schema: "moondump/v1"`) instead of formatted text |
| `--help` | Print usage only |

Text output (excerpt; real output, not hand-drawn):

```text
file            : 11317 bytes
signature       : MDMP
version         : 0x5128a793 (format version 42899)
streams         : 9
flags           : 0x0
generation flags: Normal

system          : Win32NT 5.1.2600 Service Pack 2
architecture    : x86 (1 logical processors)
MiscInfo        : v1, SizeOfInfo 24 bytes
Flags1          : 0x3  ProcessId | ProcessTimes
process ID      : 3932

modules         : 13 module(s)
  c:\test_app.exe
    range 0x400000-0x42d000  image 0x2d000  timestamp 0x45d35f6c  checksum 0x0
    RSDS 5A9832E5-2872-41C1-838E-D98914E9B7FF/1  c:\test_app.pdb

crash site:
thread          : 3060 (thread table #0)
exception code  : 0xc0000005  EXCEPTION_ACCESS_VIOLATION
      flags  = 0x1003f   eip    = 0x40429e   esp    = 0x12fe84   ebp    = 0x12fe88

stack walk:
symbol store    : 0 symbol files (0 when --symbols is not given)
  up to 64 frames per thread  scan on (scan up to 4096 bytes per thread)
  #0  thread 3060 (crash thread)
      thread-table context
      layout x86  pointer 4 bytes  window 0x12f31c-0x130000
      #0  0x7c90eb94  context  context  C:\WINDOWS\system32\ntdll.dll+0xeb94
          (empty_store)  function table: none  return site undecidable
      #1  0x7c90e9c0  scan  slot 0x12f320  C:\WINDOWS\system32\ntdll.dll+0xe9c0
          … (this walk is "the moment the dump was written"; the thread was waiting in
          ntdll at that point, 13 frames in total)
      note  frame-pointer chain broke: next frame pointer 0x0 is outside (0x12fff0, 0x130000)
      the two contexts have different instruction pointers: thread-table 0x7c90eb94, exception-site 0x40429e. the former is from dump-writing time; the walk below is the crash moment
      exception-site context
      layout x86  pointer 4 bytes  window 0x12f31c-0x130000
      #0  0x40429e  context  context  c:\test_app.exe+0x429e
          (empty_store)  function table: none  return site undecidable
      #1  0x404200  fp  slot 0x12fe8c  c:\test_app.exe+0x4200
          (empty_store)  function table: none  return site undecidable
      #2  0x4053ec  fp  slot 0x12ff74  c:\test_app.exe+0x53ec
          (empty_store)  function table: none  return site undecidable
      #3  0x7c816fd7  fp  slot 0x12ffc4  C:\WINDOWS\system32\kernel32.dll+0x16fd7
          (empty_store)  function table: none  return site undecidable
      #4  0x405443  scan  slot 0x12fff8  c:\test_app.exe+0x5443
          (empty_store)  function table: none  return site undecidable
      note  frame-pointer chain broke: next frame pointer 0x0 is outside (0x12fff0, 0x130000)
  #1  thread 4544
      …
```

`moon run examples -- testdata/test.dmp` is the runnable minimal example; its stack-walk part
carries a symbol file inline (a `.sym` matching `test.dmp`'s own debug id, embedded in the
example — in real use, pass `--symbols <dir>`):

```text
symbol table: accepted the inline test_app.sym
stack walk: thread 3060 layout x86 pointer 4 bytes frames 5 cfi frames 0 win frames 0 fp frames 3
  #0  context  0x40429e  c:\test_app.exe+0x429e  (ok)  test_app!crash_here
  #1  fp  0x404200  c:\test_app.exe+0x4200  (unresolved)
  #2  fp  0x4053ec  c:\test_app.exe+0x53ec  (unresolved)
  #3  fp  0x7c816fd7  C:\WINDOWS\system32\kernel32.dll+0x16fd7  (no_symbol_file)
  #4  scan  0x405443  c:\test_app.exe+0x5443  (unresolved)
  note  frame-pointer chain broke: next frame pointer 0x0 is outside (0x12fff0, 0x130000)
```

Library usage:

```moonbit nocheck
// All of these are raise + Option: parse failures throw named errors, and a stream the
// generator never wrote returns None. "The stream is absent" and "the stream is there but
// the table is empty" are different situations, so callers handle both explicitly.

///|
fn inspect(bytes : Bytes) -> Unit raise {
  let dump = @moondump.open_dump(bytes) // validates signature and format version
  let entries = dump.stream_directory() // stream directory, 12 bytes per entry
  match dump.modules(entries) { // ModuleList + VS_FIXEDFILEINFO + CodeView
    None => println("no ModuleList in this dump")
    Some(mods) =>
      println(
        mods.modules.length().to_string() +
        " modules, skipped malformed records: " +
        mods.skipped.to_string(),
      )
  }
  match dump.exception(entries) { // exception code, access-violation address, crash CONTEXT
    None => println("no ExceptionStream in this dump")
    Some(exc) =>
      println(
        "thread " +
        exc.thread_id.to_string() +
        " crashed at 0x" +
        exc.address.to_string(radix=16),
      )
  }
  match dump.memory_map(entries) { // unified index over MemoryList / Memory64List
    None => println("this dump carries no memory stream")
    Some(map) =>
      // An unmapped address, or one straddling two ranges, reads back as None —
      // not as "read 0 bytes".
      match dump.read_memory_at(map, 0x12f31cUL, 16) {
        None => println("virtual address not captured")
        Some(data) => println("read " + data.length().to_string() + " bytes")
      }
  }
}
```

Stack walk + symbolization:

```moonbit nocheck
///|
fn inspect_stack(bytes : Bytes, sym_text : String) -> Unit raise {
  let dump = @moondump.open_dump(bytes)
  let entries = dump.stream_directory()
  // Frame-to-module attribution and module-relative offsets both come from the module list
  let mods = match dump.modules(entries) {
    None => []
    Some(m) => m.modules
  }
  // The function-table stream is corroboration only ("was this address ever registered"),
  // it never drives the walk
  let ft = dump.function_table(entries)
  // Architecture comes from SystemInfo; which register table actually applies is decided by
  // the CONTEXT itself (see the section below). With no SystemInfo, pass 0xffff:
  // read_context will not recognize the table and returns None instead of guessing.
  let arch : UInt16 = match dump.system_info(entries) {
    None => 0xffff
    Some(si) => si.processor_architecture
  }
  let store = @moondump.symbol_store_new()
  // Only files with a valid MODULE line are accepted; bad ones land in `rejected`,
  // never silently dropped
  let accepted = @moondump.symbol_store_add(store, "test_app.sym", sym_text)
  println(
    if accepted {
      "symbol file accepted"
    } else {
      "no valid MODULE line, recorded in rejected"
    },
  )
  match
    (dump.exception(entries), dump.threads(entries), dump.memory_map(entries)) {
    (Some(exc), Some(threads), Some(map)) =>
      match @moondump.find_thread_by_id(threads, exc.thread_id) {
        None =>
          println(
            "the thread named by the exception stream is not in the thread list",
          )
        Some((_, t)) =>
          match dump.read_context(arch, exc.thread_context) {
            None =>
              println(
                "context unreadable: register table unsupported or CONTEXT size unreasonable",
              )
            Some(ctx) => {
              let opts = @moondump.stack_walk_options_default()
              // The store supplies deterministic STACK CFI/WIN rules as well as names.
              let w = dump.walk_thread_stack_with_symbols(
                map,
                mods,
                ft,
                t,
                ctx,
                opts,
                Some(store),
              )
              println(
                "layout " +
                w.layout +
                " frames " +
                w.frames.length().to_string(),
              )
              for f in w.frames {
                let sym = @moondump.symbolize_frame(f, mods, store)
                println(
                  f.kind +
                  " " +
                  @moondump.hex_uint(f.address) +
                  " " +
                  sym.status,
                )
              }
            }
          }
      }
    _ => println("missing exception / thread-list / memory stream; cannot walk")
  }
}
```

`examples/main.mbt` is the runnable version of these calls: `moon run examples -- testdata/test.dmp`.
Both snippets above have compile-checked copies in `examples/readme_check.mbt` — if the examples
drift from the API, `moon check` fails immediately instead of waiting for a reader to find out.

## Stream coverage

| Stream | Status |
| --- | --- |
| Header / StreamDirectory (unknown streams listed verbatim) | ✅ |
| SystemInfo (x86 / amd64 / arm / arm64 / ia64 platform detection) | ✅ |
| ModuleList (108-byte entries + VS_FIXEDFILEINFO + CodeView/Debug) | ✅ |
| MiscInfo v1–v5 (time zone, DST rules, XState table, Flags1 gating) | ✅ |
| ThreadList (48-byte entries + per-architecture CONTEXT tables) | ✅ |
| ExceptionStream (Windows exception codes / Linux signals / access-violation parameter conventions) | ✅ |
| MemoryList / Memory64List / MemoryInfoList (including reads by virtual address) | ✅ |
| UnloadedModuleList, HandleData, FunctionTable, ThreadInfoList, ThreadNames | ✅ format layer |
| Breakpad `.sym` symbols + deterministic CFI/WIN stack walk + `--json` report | ✅ |
| Comment(A/W), SystemMemoryInfo, ProcessVmCounters, Crashpad/Breakpad extension streams | ⛔ listed, not parsed |

The last group is deliberate: no authoritative field layout for those streams is available
offline, and this project's rule is no parser without a checkable source — and no invented
field names.

## Stack walking and symbolization

Starting from a thread's CONTEXT, the walk reconstructs the call chain using only memory that
was **actually captured into the file**. Five frame kinds, distinguished by `kind`, are never
mixed together:

- `"context"`: the instruction pointer from the CONTEXT, always the first frame — it was not
  read from the stack.
- `"cfi"`: a caller recovered by Breakpad `STACK CFI INIT` plus `STACK CFI` rows from the
  matching `.sym` file. This is rule-directed unwinding, not a guess based on whether a stack
  value looks like code.
- `"win"`: a caller recovered by Breakpad `STACK WIN` type 0 (`FrameTypeFPO`) or type 4
  (`FrameData`). Type 4 records may carry a register program; overlapping type 4 ranges take
  precedence over type 0.
- `"fp"`: the frame-pointer fallback. x86 reads `[EBP+4]`, amd64 reads `[RBP+8]`, arm64 reads
  `[X29+8]`. It works for standard frame-pointer prologues, but an omitted frame pointer breaks
  the chain and the break location goes into `notes`.
- `"scan"`: stack-window scanning at pointer width. It can recover candidates after precise
  unwinding and the frame-pointer chain stop, but stale local values also count — callers must
  treat these as approximations. Only truly adjacent duplicate code slots merge; a non-code or
  already-covered slot ends the run.

A deterministic prefix stays in recovered caller order. A missing rule may continue with the
explicitly labeled FP/scan fallback; a matching rule that fails stops that walk rather than
silently relabeling the failed step as a heuristic frame. The JSON counters `cfi_frames`,
`win_frames`, and `fp_frames` are recounted after truncation and always agree with `frames`.

CFI evaluation follows Breakpad's postfix language (`+ - * / % @`, unary `^`, and
value-first assignment), including smashed LTO assignments such as `=$T0`. `.cfa` is evaluated
first; `.ra` and saved-register rules then use the original callee registers and the computed
CFA. INIT ranges are half-open, delta rows apply at or before the lookup PC, and later duplicate
rows replace earlier ones. Initial lookup uses the exact IP; recovered x86/amd64 callers use
return PC−1 and arm64 callers use PC−4, while reported frame addresses remain unchanged.
Arithmetic wraps at the CONTEXT pointer width. Only architecture-appropriate callee-saved
registers survive omitted rules. `.undef` explicitly invalidates a register; an unsupported,
unreadable, or otherwise failed CFA/RA/PC/SP/auxiliary rule stops deterministic unwinding.
Malformed `STACK` records with a readable address and extent remain addressable, so a broken
rule cannot be mistaken for a missing rule and silently replaced by a heuristic frame.

WIN evaluates the declared FPO layout or FrameData program, including `.cbCalleeParams` from
the previously unwound inner frame and Breakpad's bounded return-address probe. FrameData
programs read the full current register state before the caller is reduced to WIN-preserved
registers; explicit program assignments to preserved registers are retained. WIN metadata
numbers are hexadecimal. Recovered IPs below 4 KiB end the stack; the recovered SP must
increase, except that the first unwind may be a register-only return with unchanged SP.
Repeated IPs remain valid so recursive call chains are not truncated.

Each frame also carries two pieces of corroboration: `return_site` (`"call"` / `"no_call"` /
`"unknown"` — whether the bytes before this return address encode `E8` or `FF /2,4`) and
`in_function_table` (whether the function-table stream ever registered this address). Both are
evidence only — **neither decides whether the frame is kept**.

Pointer width follows **the field table the CONTEXT itself identifies** (`StackWalk.layout` is
its name), not a guess from the SystemInfo architecture: in a WOW64 dump, SystemInfo can say
amd64 while the same thread's context is a 716-byte x86 table whose stack slots hold 4-byte
pointers. When the field table cannot be identified, `supported = false` with a `reason`, and
not a single frame is fabricated. There is no WOW64 sample in the public corpus, so this rule
is a design decision based on field-table length, not a measured claim.

Symbolization uses Breakpad `.sym` files: `MODULE` / `FILE` / `FUNC` / line records directly
following a FUNC / `PUBLIC`. Module matching falls back in three steps — debug id → pdb name →
module name — with `matched_by` recording which step hit. Ambiguous module matches are usable
for name lookup but are refused for deterministic unwinding. `symbol.status` is a closed set
that separates the reasons "no symbol" can happen:

| status | Meaning |
| --- | --- |
| `ok` | Hit a FUNC or PUBLIC record |
| `unresolved` | A symbol file is loaded, but the address falls into no FUNC/PUBLIC |
| `ambiguous` | Multiple `.sym` files matched; the first is used, `candidates` gives the count |
| `no_module` | The address is in no module, so no module-relative offset can be computed |
| `no_symbol_file` | The symbol store has no `.sym` for this module |
| `empty_store` | The symbol store is empty (`--symbols` not given) |

## Capability matrix

“Supported” means implemented against a checkable format/source and covered by tests;
“approximate” means useful evidence that must not be presented as a confirmed call chain.

| Capability | Status | Boundary |
| --- | --- | --- |
| Header, stream directory, SystemInfo, modules, misc/thread/exception streams | Supported | Offsets and field widths checked against the Windows SDK/Crashpad |
| MemoryList / Memory64List / MemoryInfoList and bounded virtual-address reads | Supported | Overlap and clipping behavior is explicit |
| x86 / amd64 / arm64 CONTEXT decoding | Supported | arm64 has synthetic coverage, no public real arm64 dump |
| Breakpad `MODULE` / `FILE` / `FUNC` / `PUBLIC` / line records | Supported | MoonBit CLI reads text `.sym`; auxiliary Python tool can convert PDB public symbols |
| Breakpad `STACK CFI INIT` / `STACK CFI` | Supported | CFA/RA/register rules, postfix arithmetic, dereference, assignment, `.undef` |
| Breakpad `STACK WIN` type 0 and type 4 | Supported | Declared FPO layout, FrameData program, overlap precedence, bounded RA probe |
| Frame-pointer chain | Approximate | Standard prologue only; omitted or corrupted FP ends the chain |
| Stack-window scan | Approximate | May retain stale locals; adjacent duplicate runs are pruned |
| x64 binary `UNWIND_INFO` | MoonBit CLI, bounded | Repeated `--image` loads exact RSDS-matched AMD64 PE images; native `.pdata/.xdata` reader handles common version-1 GPR rules, chained records, prologs and supported epilogs. Missing stack bytes or unsupported operations stop deterministic unwinding |
| Open-ended Breakpad RA/EBP search beyond the bounded WIN probe | Unsupported | No guessed return-address search |
| ARM64 pointer-authentication stripping | Unsupported | Raw recovered addresses are retained |
| PDB public symbols | Auxiliary tool, bounded | `tools/pdb_to_sym.py` checks GUID+age and converts `S_PUB32` records to `.sym`; nearest public names are hints, with no private functions or source lines |
| PDB symbol-server downloads | Auxiliary tool, bounded | Explicit HTTP(S) server URL; exact GUID+age check before cache or use; no compressed `.pd_` fallback |
| `minidump-stackwalk --json` field compatibility | Unsupported | JSON is moondump's own documented `moondump/v1` schema |

### Native x64 unwind and optional PDB tools

The MoonBit CLI accepts matching PE images directly. A minidump usually records a module's
identity and stack, not its complete `.pdata/.xdata` bytes. Image identity is checked against
the dump's RSDS GUID and age; a different same-name binary is never substituted. Python 3
standard-library tools remain available for PDB public symbols and an independent x64 check.

```sh
# Convert a local PDB's public symbols to the .sym format read by moondump.
python tools/pdb_to_sym.py --image app.exe --pdb app.pdb --output _scratch/symbols/app.sym
moon run cmd/main -- crash.dmp --symbols _scratch/symbols

# Or request the exact PDB from a chosen HTTP(S) symbol server and cache it.
python tools/pdb_to_sym.py --image app.exe --server https://msdl.microsoft.com/download/symbols --output _scratch/symbols/app.sym

# Unwind x64 frames from the captured stack and matching PE .pdata/.xdata.
moon run cmd/main -- crash.dmp --image app.exe --image kernel32.dll --no-scan

# Independent Python crosscheck with optional PDB public-name hints.
python tools/x64_stack.py --dump crash.dmp --image app.exe --pdb app.pdb
```

Both walkers accept repeated image paths for calls crossing modules and stop when the next
image, stack slot, unwind opcode, or epilog form is unavailable. The Python `--server` can replace
`--pdb` for public-name lookup. The PDB converter emits
public names only, not private function ranges or source lines; the x64 walker labels them
`public-nearest` so an address is not mistaken for an exact function match. Both paths have
synthetic fixture coverage. A locally generated optimized MSVC crash triplet also verified
four x64 frames and converted 3,812 PDB publics; its dump, EXE, and PDB remain ignored under
`testdata/local/`, while the source is `testdata/generators/x64_sample.c`. Supplying the matching
system DLL images extended both native and Python walks to five verified return slots. A local HTTP symbol-server
test exercises download and identity validation; no external server response has been tested yet.

## JSON report (schema `moondump/v1`)

```bash
moon run cmd/main -- testdata/test.dmp --json
```

This is **moondump's own schema**, not the output format of `minidump-stackwalk --json`: with
no way to byte-compare against that tool offline, no field compatibility is claimed (the
document's `generator.note` says the same). What can be claimed: a stable shape, constant
fields, and a single source of truth with the text output — the same parse results in a
different arrangement, with no second set of heuristics.

Rules:

- The top level has **exactly 17 fields, always present, in fixed order**: `schema, generator,
  file, streams, system_info, misc_info, modules, unloaded_modules, threads, exception, stacks,
  memory, thread_names, thread_infos, handles, function_table, symbol_store`. A missing value is
  `null`, never an absent key; reordering the fields is a schema change and bumps the version.
- Addresses are always hex strings (`"0x7ff6e7c40000"`), 64-bit lengths are always decimal
  strings (`"8408702"`); only quantities that fit in 32 bits are JSON numbers — double precision
  is exact only up to 2^53, and addresses and file sizes do not get to gamble on that.
- A section that fails to parse becomes `{"kind": "...", "message": "..."}` and the document
  still ships; whole-document failures (bad arguments, unreadable file, invalid signature)
  produce only `{schema, generator, error}`.
- Long lists are wrapped as `{count, truncated, items}` with a cap of 2000 entries; truncation
  is stated in the document, never silent.

Excerpt (`--json`, indented by 2):

```json
{
  "schema": "moondump/v1",
  "generator": { "name": "moondump", "version": "0.1.2", "note": "..." },
  "file": {
    "path": "testdata/test.dmp", "size": "11317", "signature": "MDMP",
    "signature_raw": "0x504d444d", "format_version": 42899, "format_version_known": true,
    "number_of_streams": 9, "time_date_stamp": 1171480435, "minidump_type": ["Normal"]
  },
  "exception": {
    "thread_id": 3060, "code": "0xc0000005", "code_name": "EXCEPTION_ACCESS_VIOLATION",
    "parameters": ["0x1", "0x45"]
  },
  "stacks": {
    "memory_map": "present", "max_frames": 64, "max_scan_bytes": 4096, "scan": true,
    "symbolicated": false, "walked": 3, "skipped_threads": 0,
    "items": { "count": 3, "truncated": false, "items": [
      {
        "thread_id": 3060, "source": "exception_context", "layout": "x86",
        "pointer_size": 4, "supported": true,
        "window": { "low": "0x12f31c", "high": "0x130000", "size": "3300" },
        "frame_count": 5, "cfi_frames": 0, "win_frames": 0, "fp_frames": 3,
        "scanned_slots": 95, "scan_limited": false,
        "notes": ["frame-pointer chain broke: next frame pointer 0x0 is outside (0x12fff0, 0x130000)"],
        "frames": [
          {
            "index": 0, "ip": "0x40429e", "kind": "context", "stack_slot": null,
            "module": "c:\\test_app.exe", "module_index": 0, "offset": "0x429e",
            "function_table": null, "return_site": "unknown", "symbol": null
          }
        ]
      }
    ] }
  }
}
```

`stacks.items[i].source` says which CONTEXT this walk came from: `exception_context` (the
moment of the crash) or `thread_table_context` (the moment the dump was written). When the
crash thread's two contexts have different instruction pointers, both walks are emitted, and
`items[0]` is always the crash-site one; the text CLI also walks both, it just puts "the next
one is the crash moment" in front of the reader's eyes instead of in the ordering. The
remaining threads follow in thread-table order.

The library can hand you the `Json` value directly, no text in between:
`dump.report_json(opts)`; failed documents come from `@moondump.json_failure(kind, message)`;
printing uses `json_report_text`.

## Two findings from real dumps

Real WER dumps write the `FunctionTableStream` **in a layout that does not match the SDK's
declared strides**. The declared 32-byte stride leaves only 6 of 113 records self-consistent;
after sweeping every start offset against every record width, the only self-consistent layout
starts at `SizeOfHeader + SizeOfAlignPad` with record width
`SizeOfDescriptor + SizeOfNativeDescriptor + SizeOfFunctionEntry + SizeOfAlignPad`
(184 bytes) — i.e. "descriptor + native descriptor + **inline function entries** + padding",
with the x64 `IMAGE_FUNCTION_ENTRY` triple inlined into each record.

The implementation does not pick a side: both candidate layouts are checked against the
evidence, and the self-consistent one wins; if neither is consistent, the declared stride is
used and `layout_ok = false` is set, with the CLI printing "neither layout is self-consistent;
reading with the declared stride — do not trust these results".

The crash thread in `test.dmp` has **two contexts parked in completely different places**: the
exception stream's CONTEXT has instruction pointer `0x40429e`
(`c:\test_app.exe+0x429e` — the crash point itself), while the same thread's CONTEXT in the
thread table has `0x7c90eb94` (`ntdll.dll+0xeb94` — by the time the dump was written, the
thread was no longer at the crash site). Walking only the thread-table context never shows the
crash site; walking only the exception context never shows what the thread was waiting on. So
both are emitted. Details in `docs/proposal.md` §8 (Chinese), including how this finding once
cost the JSON output an entire stack.

## Robustness

- All RVA/length arithmetic uses saturating add and multiply; any out-of-bounds access becomes
  a named `ParseError` variant (`Truncated` / `RvaTooLarge` / `BadStreamCount` / `InvalidUtf16`
  etc.). Nothing panics.
- Malformed fixtures (directory RVA out of range, fabricated entry counts) are exercised in
  tests — see `corpus/corpus_test.mbt`.
- The UTF-16LE decoder rejects lone surrogates with `InvalidUtf16`; no silent replacement.
- Large files are never copied into memory wholesale: the reader maps ranges lazily.
- In `--json` mode, stdout carries exactly one document: MoonBit has no stderr channel in this
  toolchain, so bad arguments, file-read failures, and invalid signatures all become the
  document's `error` field. Callers get either a report that `JSON.parse`s or a well-formed
  failure report — never text mixed with logs.

## Testing and verification

```bash
moon info && moon fmt
moon check --deny-warn
moon test                  # wasm
moon test --target native  # native
python -m unittest discover -s tools -p 'test_*.py'  # 32 Python and native-CLI integration tests
```

- **Public-corpus regression**: all seven rust-minidump fixtures run a full-field summary
  (stream count, module count, thread count, exception code, memory-stream state, stack
  counts, ...), and even the malformed dumps must produce a complete document — see
  `corpus/corpus_test.mbt`.
- **JSON goes through the full pipeline**: `report_json` → `stringify` → `@json.parse` reads
  the text **back**, then asserts the reparsed value equals the in-memory one
  (`corpus/json_corpus_test.mbt`). Checking only the in-memory `Json` proves nothing about
  whether the text is valid JSON with these field names and this nesting — and text is exactly
  what upstream scripts consume.
- **Both output channels share one source**: the JSON per-frame summaries and the text stack
  walk come from the same values; each frame's `kind`/address/slot/module attribution must
  agree.
- **Independent deterministic-unwind semantics**: synthetic amd64/x86 fixtures assert the
  expected caller IP/SP directly from hand-derived CFI and WIN rules. They cover optimized
  callers without frame pointers, INIT/row selection, `.cfa`/`.ra` ordering, value-first and
  smashed assignments, callee-saved registers, `.undef`, exact initial CONTEXT PC versus
  adjusted return PC, malformed-rule fail-closed markers, WIN overlap precedence,
  FrameData full-register evaluation, explicit preserved-register assignments,
  `.cbCalleeParams`, bounded RA probing, recursive stacks, failure-without-heuristic-relabeling,
  and missing-rule fallback. These expectations are derived from Breakpad's documented rules,
  not from the walker's own output.
- **Real optimized x64 CFI crosscheck**: a local `/O2` MSVC program with no frame pointer in
  the crash frame was dumped through `MiniDumpWriteDump`. Three narrow CFI rules were derived
  from independent `dumpbin /UNWINDINFO` records, then the MoonBit CLI recovered three `cfi`
  callers with `--no-scan`; the Node byte oracle checked all three return slots (`bad=0`).
  The rules are local to that build and are not a general PE-to-CFI conversion. Reproduction
  steps are in `testdata/generators/README.md`.
- **An independent oracle for the stack walk**: `testdata/oracle/stack_oracle.js` reads the raw
  stack slot table, frame-pointer chain, and module list straight from the bytes per the SDK
  layout (no heuristics at all). `stack_crosscheck.js` checks every stack-backed
  `cfi`/`win`/`fp`/`scan` frame's `(slot, address)` pair and module attribution. A deterministic
  `cfi`/`win` frame marked `direct` has no source slot; its address and module offset are checked
  against the independently extracted module list instead. The scripts share zero code with the
  implementation and can be re-run directly:

  ```bash
  node testdata/oracle/stack_oracle.js testdata/test.dmp > /tmp/golden.txt
  moon run cmd/main --target native -- testdata/test.dmp > /tmp/cli.txt
  node testdata/oracle/stack_crosscheck.js /tmp/golden.txt test.dmp /tmp/cli.txt
  ```

  The last line prints `checked=<non-context frames> direct=<register-only frames> bad=<mismatches>`;
  `bad` must be 0. Latest five-corpus run: 269 checked frames, 0 direct frames, `bad=0`.
- **What is deliberately not claimed**: this machine has no `minidump-stackwalk` binary and no
  offline channel to byte-compare against it, so no field compatibility with its output is
  claimed; the only claims are the same-source, re-runnable checks above.
- **Real WER dumps** are run locally only (they contain process memory and user-name paths and
  never enter the repository); they are how layout-level mismatches like the `FunctionTableStream`
  one get found.

## Test corpus

`testdata/*.dmp` all come from [rust-minidump](https://github.com/rust-minidump/rust-minidump)'s
`testdata/` (MIT; the full license text ships alongside), with per-file coverage notes in
`testdata/README.md`. Real WER dumps generated on this machine contain process memory and
user-name paths, **never enter the repository**, and are used for local cross-checking only;
`.gitignore` blocks them via `*.dmp` + `testdata/local/` + `_scratch/`.

CI (`.github/workflows/ci.yml`) checks, builds, tests and runs the example on wasm,
wasm-gc, js and native. The native job also runs Python/CLI integration tests and
the independent raw stack-slot check. See `THIRD_PARTY_NOTICES.md` for upstream notices.

FILE record indices are limited to 0..1048575 because the public file-name table
is a dense array. Larger indices are counted as bad records; lookup checks the
original 64-bit index before converting it to an array index.

## Acknowledgement

- [rust-minidump](https://github.com/rust-minidump/rust-minidump) — MIT; test corpus and behavioral reference.
- [Google Breakpad](https://github.com/google/breakpad) / [Crashpad](https://github.com/google/crashpad) — format documentation, extension stream numbers, and the CFI/WIN/postfix unwind semantics.
- Microsoft Windows SDK `minidumpapiset.h` — the final authority on field offsets.
