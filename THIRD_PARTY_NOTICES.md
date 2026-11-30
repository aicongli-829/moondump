# Third-party sources

moondump's own implementation is licensed under Apache-2.0 (see LICENSE).
The following upstream sources informed the format/algorithm implementation or
provide files redistributed in this repository. Their notices remain applicable.

| Source | Use | License / notice |
| --- | --- | --- |
| [rust-minidump](https://github.com/rust-minidump/rust-minidump) | Behavioral reference and public `testdata/*.dmp` fixtures | MIT; full notice in [testdata/LICENSE-rust-minidump.txt](testdata/LICENSE-rust-minidump.txt) |
| [Google Breakpad](https://github.com/google/breakpad) | `.sym` format, CFI/postfix evaluation and x86 WIN unwind semantics; reference files: `docs/symbol_files.md`, `src/processor/cfi_frame_info.cc`, `postfix_evaluator-inl.h`, `stackwalker_x86.cc` | BSD-3-Clause for these processor sources; upstream copyright and terms in [LICENSE-breakpad.txt](LICENSE-breakpad.txt) |
| [Crashpad format documentation](https://chromium.googlesource.com/crashpad/crashpad/+/main/doc/minidump_file_format.md) | Format documentation and extension identifiers; no Crashpad source or fixtures redistributed | [Upstream license](https://chromium.googlesource.com/crashpad/crashpad/+/main/LICENSE) |
| Microsoft Windows SDK `minidumpapiset.h`, `winnt.h` and [x64 exception handling](https://learn.microsoft.com/en-us/cpp/build/exception-handling-x64) | Structure definitions and unwind specification; offsets cited in source | Specification reference; SDK source is not redistributed |

MoonBit runtime/core and `moonbitlang/x` are dependencies resolved by the MoonBit
toolchain and package manager; their upstream licenses apply separately.
