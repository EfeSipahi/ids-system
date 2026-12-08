# Licences of code compiled into the programs

`tools/release.sh` puts these into a release's `licenses/` folder, beside the licences it takes from the Go module cache. These are kept here because the module that compiles them in does not carry them.

The `go-re2` library (github.com/wasilibs/go-re2 v1.13.0, used since [development-plan-re2.md](../../docs/engine/development-plan-re2.md)) is RE2 compiled to WebAssembly and then to Go code. Its build (`buildtools/wasm/Dockerfile` in the module) compiles in:

| File | What | Version | Taken from |
| --- | --- | --- | --- |
| `RE2.txt` | Google's RE2, BSD-3-Clause | tag 2025-11-05 | github.com/google/re2, `LICENSE` |
| `Abseil.txt` | Abseil, which RE2 needs, Apache 2.0 | tag 20240722.0 | github.com/abseil/abseil-cpp, `LICENSE` |
| `wasi-libc.txt` | The C library of the WebAssembly toolchain (wasi-sdk 25): its licence note, the MIT licence chosen of its three, and the licences of its parts from musl and cloudlibc | branch main, 8 December 2026 | github.com/WebAssembly/wasi-libc, `LICENSE`, `LICENSE-MIT`, `libc-top-half/musl/COPYRIGHT`, `libc-bottom-half/cloudlibc/LICENSE` |

Update them when `go-re2` is updated: its `buildtools/wasm/version.txt` names RE2's version and its Dockerfile Abseil's.
