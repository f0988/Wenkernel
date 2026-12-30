# Third-Party Notices

Wenkernel links the following third-party source code into the kernel image.
All components are permissively licensed. The full license text shipped by
each upstream project is kept next to its sources.

---

## Zstandard (zstd) 1.6.0

- Upstream: https://github.com/facebook/zstd (tag `v1.6.0`)
- License: BSD-3-Clause (upstream is dual-licensed BSD-3-Clause / GPL-2.0;
  WenKernel uses the BSD-3-Clause option)
- License file: `third_party/zstd/LICENSE`
- Copyright: Meta Platforms, Inc. and affiliates
- Vendored files: `third_party/zstd/zstd.h`, `zstd_errors.h`,
  `third_party/zstd/common/*`, `third_party/zstd/decompress/*`
- Modifications: **none** (a subset of upstream files is compiled; no file
  content was changed; the optional `decompress/huf_decompress_amd64.S` is
  not vendored). `ZSTD_LEGACY_SUPPORT=0`, `ZSTD_DISABLE_ASM` and
  `ZSTD_NO_INTRINSICS` are build-time options only.
- Used for: SquashFS compression id 6, external initrd with zstd magic.

## xz-embedded (XZ Embedded)

- Upstream: https://github.com/tukaani-project/xz-embedded
- Version: upstream git snapshot (`master`, commit
  `52f2742ffcc8e19ad8fed94c03b8b16337b28bd0`, 2026-11-20)
- License: 0BSD (public-domain-equivalent)
- License file: `third_party/xz/COPYING`
- Copyright: Lasse Collin, Igor Pavlov
- Vendored files: `third_party/xz/xz.h`, `xz_private.h`, `xz_stream.h`,
  `xz_lzma2.h`, `xz_dec_stream.c`, `xz_dec_lzma2.c`, `xz_dec_bcj.c`,
  `xz_crc32.c`, `xz_crc64.c`, `xz_sha256.c`, `xz_config.h`
- Modifications:
  - `third_party/xz/xz_config.h` was adapted for WenKernel: enables
    `XZ_USE_CRC64`, `XZ_USE_SHA256`, `XZ_DEC_ANY_CHECK` and all BCJ filters
    (`XZ_DEC_X86`, `XZ_DEC_ARM`, `XZ_DEC_ARMTHUMB`, `XZ_DEC_ARM64`,
    `XZ_DEC_RISCV`, `XZ_DEC_POWERPC`, `XZ_DEC_IA64`, `XZ_DEC_SPARC`);
    the allocation macros map to the standard `malloc`/`free` symbols
    provided by `third_party/compat/codec_alloc.c`. The modification is
    marked with a comment at the top of the file.
  - All other vendored xz files are unmodified.
- Used for: SquashFS compression id 4, external initrd with xz magic.

## LZ4 1.12.0

- Upstream: https://github.com/lz4/lz4 (tag `v1.12.0`)
- License: BSD-2-Clause
- License file: `third_party/lz4/LICENSE`
- Copyright: Yann Collet
- Vendored files: `third_party/lz4/lz4.c`, `third_party/lz4/lz4.h`
- Modifications: **none**. The whole `lz4.c` is compiled (compression and
  decompression); WenKernel only calls `LZ4_decompress_safe`.
- Used for: SquashFS compression id 5 (raw block), external initrd with the
  Linux legacy LZ4 frame magic `0x18424C21`.

---

## Spleen (bitmap font)

- Upstream: https://github.com/fcambus/spleen
- License: BSD-2-Clause
- License file: see upstream `LICENSE` (BSD-2-Clause); copyright notice retained here
- Copyright: Frederic Cambus
- Vendored/generated file: `drivers/fb/font8x16.h` (8x16 bitmap, ASCII `0x20..0x7E`)
- Generator script: `tools/bdf2font.py`
- Modifications: converted from the Spleen BDF source to a C++ header; only printable ASCII glyphs are included.
- Used for: framebuffer console (`fbcon`) text rendering.

---

## Compatibility shims (WenKernel original code)

- `third_party/compat/string.h` — minimal freestanding declarations
  (`memcpy`, `memmove`, `memset`, `memcmp`, `strlen`).
- `third_party/compat/stdlib.h` — declarations for `malloc`, `calloc`,
  `realloc`, `free`.
- `third_party/compat/codec_alloc.c` — routes `malloc`/`calloc`/`free` to the
  Rust kernel heap (`wenkernel_kmalloc`, `wenkernel_kcalloc`,
  `wenkernel_kfree`); `realloc` returns `NULL` because the decode paths do
  not use it.

These files are original WenKernel code and are not covered by the upstream
licenses above.

---

## Not used

- LZO: GPL-2.0, deliberately excluded.
- Linux `lib/decompress_*.c`: GPL-2.0 wrapper code, deliberately not copied.
- bzip2 / brotli / lzma-alone: no current need.

---

## Rust crates (linked into `libwenkernel_sys.a`)

Policy: permissive only (MIT / Apache-2.0 / BSD-2 / BSD-3 / 0BSD / ISC / Zlib).
Every crate must build for `x86_64-unknown-none` with `-C target-feature=-sse,-sse2`,
`panic=abort`, and `default-features = false` (no `std`, no `alloc`). Versions are
pinned by `Cargo.lock`; bump them and re-run the boot `crypto::selftest()`.

| Crate | Version | License | Used for | Upstream |
|---|---|---|---|---|
| `md4` | 0.11.0 | MIT OR Apache-2.0 | CIFS NTLM NT hash (`crypto::md4`) | https://github.com/RustCrypto/hashes |
| `md-5` | 0.11.0 | MIT OR Apache-2.0 | MD5 digest / HMAC-MD5 inner (`crypto::md5`) | https://github.com/RustCrypto/hashes |
| `sha2` | 0.11.3 | MIT OR Apache-2.0 | SHA-256 digest / HMAC-SHA256 (`crypto::sha256`) | https://github.com/RustCrypto/hashes |
| `hmac` | 0.13.0 | MIT OR Apache-2.0 | RFC 2104 HMAC (`crypto::hmac_md5`, `hmac_sha256`) | https://github.com/RustCrypto/MACs |
| `aes` | 0.9.4 | MIT OR Apache-2.0 | AES-128 block cipher, fixslice portable backend | https://github.com/RustCrypto/block-ciphers |
| `rand_chacha` | 0.10.1 | MIT OR Apache-2.0 | Global RNG: ChaCha20 (`rand.rs`) | https://github.com/rust-random/rand |
| `rand_core` | 0.10.1 | MIT OR Apache-2.0 | `Rng` / `SeedableRng` traits for the RNG | https://github.com/rust-random/rand |
| `spin` | 0.12.3 | MIT | no_std spin lock guarding the RNG state | https://github.com/mvdnes/spin-rs |

Transitive (pulled in by the above, same license family): `cipher` 0.5.3,
`crypto-common` 0.2.2, `digest` 0.11.3, `block-buffer` 0.12.3, `hybrid-array`
0.4.16, `typenum` 1.20.1, `ctutils` 0.4.9, `cmov` 0.5.4, `inout` 0.2.6,
`cfg-if` 1.0.5, `cpubits` 0.1.1, `cpufeatures` 0.3.2, `libc` 0.2.192
(build-only), `ppv-lite86` 0.2.21 (ChaCha vector backend; falls back to its
generic pure-integer path on this target), `zerocopy` / `zerocopy-derive`
0.8.66, `proc-macro2` / `quote` / `syn` / `unicode-ident` (build-only).

Modifications: **none** — the crates are used as published. WenKernel code only wraps
them (`rust/wenkernel-sys/src/crypto.rs`) to keep the one-shot `&[u8]` API and the
"no padding, `iv` read-only" CBC semantics the filesystem backends expect.

**Version pin rationale:** `aes` 0.8.x does **not** compile for this target —
its fixslice backend trips LLVM `Do not know how to split the result of this
operator` once SSE/SSE2 are disabled (128-bit intermediate values). 0.9.x
rewrote that path and builds clean. Do not downgrade.

**No runtime CPU dispatch allowed.** Both `aes` and `sha2` pick an accelerated
backend by probing CPUID at runtime (`cpufeatures`) and then execute SSE/SHA-NI
intrinsics. The kernel never enables SSE (`CR4.OSFXSR`) and does not save XMM
state, so those paths would `#UD` on any real CPU — and QEMU's default CPU has no
AES-NI/SHA-NI, so the boot self-test cannot catch it. Therefore:

- `aes`: forced to the fixslice software backend by
  `--cfg aes_backend="soft"` in `.cargo/config.toml` (target rustflags).
- `sha2`: forced by the `force-soft` feature in `rust/wenkernel-sys/Cargo.toml`.

Verify after any bump: `objdump -d libwenkernel_sys.a | grep -E "aesenc|sha256rnds2"`
must return nothing, and no `features_aes` / `shani` symbols may remain.

`rand_chacha`'s `ppv-lite86` backend has the same class of hazard, but it selects
its vector implementation at **compile** time (`cfg(target_feature = "sse2")`),
not at runtime, so disabling SSE2 already drops it to the generic integer path —
verified by `objdump` (no `pxor`/`paddq`/`pshufb` in the archive).

CBC chaining is implemented in `crypto.rs` rather than pulling the `cbc` crate:
the backends control the IV themselves and explicitly do not want padding.

---

## Reporting

If a vendored file is updated, also update this file (version, source URL,
modification list), and re-run the freestanding `gcc -fsyntax-only` check plus
`cargo check --release`.
