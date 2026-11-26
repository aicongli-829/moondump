# Local x64 unwind verification

`x64_sample.c` deliberately raises a breakpoint inside optimized code, catches
it, and writes a minidump. It does not read or dump another process. Build from
a **Visual Studio x64 Developer Command Prompt** in the repository root:

```bat
mkdir testdata\local
mkdir _scratch
cl /nologo /O2 /Z7 /Fo:testdata\local\x64_sample.obj /Fe:testdata\local\x64_sample.exe testdata\generators\x64_sample.c /link /DEBUG /PDB:testdata\local\x64_sample.pdb dbghelp.lib
testdata\local\x64_sample.exe
python tools\pdb_to_sym.py --image testdata\local\x64_sample.exe --pdb testdata\local\x64_sample.pdb --output _scratch\symbols\x64_sample.sym
python tools\x64_stack.py --dump testdata\local\x64_sample.dmp --image testdata\local\x64_sample.exe --pdb testdata\local\x64_sample.pdb
```

For an independent check of each returned address against the raw minidump
stack slots, redirect the Node oracle and Python walker output to files under
`_scratch/`, then run:

```bat
node testdata\oracle\stack_oracle.js testdata\local\x64_sample.dmp > _scratch\x64_oracle.txt
python tools\x64_stack.py --dump testdata\local\x64_sample.dmp --image testdata\local\x64_sample.exe --pdb testdata\local\x64_sample.pdb > _scratch\x64_walk.txt
python tools\check_x64_slots.py _scratch\x64_oracle.txt _scratch\x64_walk.txt
```

The local run on 2026-11-26 reported `checked=4 bad=0`.

## Native MoonBit binary x64 unwind

Supply the exact EXE and system DLL images recorded by this machine's dump.
The CLI compares each image's RSDS GUID+age with the dump before using PE
`.pdata/.xdata`; it does not need Python or a generated `.sym` at runtime.

```bat
moon run cmd/main --target native -- testdata\local\x64_sample.dmp --image testdata\local\x64_sample.exe --image C:\Windows\System32\kernel32.dll --image C:\Windows\System32\ntdll.dll --no-scan > _scratch\x64_native_cli.txt
python tools\check_x64_slots.py _scratch\x64_oracle.txt _scratch\x64_native_cli.txt
```

The 2026-11-26 local run recovered five `unwind-info` callers from the crash
context with `checked=5 bad=0` against the independent raw-byte oracle.

## Real optimized CFI through the MoonBit CLI

The MSVC build used for the local check had three relevant `dumpbin /UNWINDINFO`
entries: `7270–729E` (ALLOC_SMALL `0x48`), `72D0–72E6` (ALLOC_SMALL
`0x28`), and `72B0–72C7` (ALLOC_SMALL `0x28`). The current context PC was
RVA `7290`; recovered return addresses use `PC-1`, giving `72DD` and `72BD`.
These RVAs can change with compiler version or build options, so verify them
against the freshly generated dump and `dumpbin` output before using them.

```bat
dumpbin /UNWINDINFO testdata\local\x64_sample.exe > _scratch\x64_unwind_dumpbin.txt
python tools\pdb_to_sym.py --image testdata\local\x64_sample.exe --pdb testdata\local\x64_sample.pdb --output _scratch\x64_public.sym
python tools\dumpbin_cfi_probe.py --image testdata\local\x64_sample.exe --dumpbin _scratch\x64_unwind_dumpbin.txt --sym _scratch\x64_public.sym --rva 0x7290 --rva 0x72dd --rva 0x72bd --output _scratch\symbols\x64_sample.sym
moon run cmd/main --target native -- testdata\local\x64_sample.dmp --symbols _scratch\symbols --no-scan > _scratch\x64_cfi_cli.txt
node testdata\oracle\stack_crosscheck.js _scratch\x64_oracle.txt x64_sample.dmp _scratch\x64_cfi_cli.txt
```

The 2026-11-26 run produced three `cfi` callers and `checked=3 direct=0 bad=0`.
The probe generator writes one-byte CFI ranges only for the observed PCs and
requires matching simple `ALLOC_SMALL` records in both `dumpbin` output and the
PE. This demonstrates the MoonBit CFI mechanism on a real optimized dump; it
does not supply generic unwind rules for other binaries or instruction sites.

The dump, PE, PDB, object, and linker intermediates remain under ignored
`testdata/local/`. Do not commit them: even this generated dump records machine
paths and process memory. Frame addresses change across runs due to ASLR, so
check the `unwind-info` frame kinds and captured return slots rather than fixed
absolute addresses. Only the C source and these instructions belong in the
repository.
