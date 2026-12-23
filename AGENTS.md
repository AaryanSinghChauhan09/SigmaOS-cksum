# AGENTS.md — SigmaOS-cksum

## Build & Test

```sh
cargo build
cargo test
cargo clippy -- -D warnings
cargo fmt --check
```

## Rules

- No unsafe code (`#![forbid(unsafe_code)]`).
- No hardcoded secrets — env vars or secret manager only.
- GPL-3.0-or-later. SigmaOS identity only; no upstream project references.
- Single `main` branch; feature branches only for work needing tests.
- Tests follow AAA pattern.
- Component manifest: `COMPONENT.toml`. Interconnect: `tools-sigmaos.sh`.
- NO DEMO & NO STUB — real working code only.
- Fidelity target: byte-identical observable behaviour vs the reference
  tool where applicable.

## Component notes

- cksum(1)-compatible checksum tool: faithful port of GNU coreutils
  9.4 cksum.c + digest.c (HASH_ALGO_CKSUM) — POSIX CRC-32 slicing-by-8
  stream with length fold, bsd/sysv sums, and the full digest framework:
  -a/--algorithm {bsd,sysv,crc,md5,sha1,sha224,sha256,sha384,sha512,
  blake2b,sm3} via argmatch_exact, -l/--length (xdectoumax base-10,
  unsigned '-' rejection, EOVERFLOW diagnostic, %8 + 512-bit blake2b
  cap), --base64/--raw/--untagged/--tag/--debug (lazy once-only pclmul
  notice inside first CRC stream), -z NUL delimiter + filename
  unescaping, and -c check mode with per-line algorithm-tag detection,
  tagged (BSD `ALG (file) = digest`) and untagged forms, hex + base64
  auto-detection via valid_digits length rules (bits%3 padding),
  --quiet/--status/--strict/--warn/--ignore-missing, escaped filenames,
  and GNU getopt_long emulation incl. ambiguous/abbrev/`=arg` errors.
- Hash engines: RFC1321 MD5, SHA-1, SHA-256/224, SHA-512/384 (128-bit
  length field), BLAKE2b unkeyed variable-outbytes streaming
  (last-block flag semantics), SM3 (XOR feed-forward, P0/P1 rounds,
  rol(T_j,j) constants).
- Differential contract: stdout/stderr/exit byte-identical to GNU
  cksum 9.4 across all algorithms, output formats, check-mode files
  (incl. malformed/mutated fuzz), and option-error paths.

## Repository Skill

- Read `.agents/skills/sigmaos-cksum-maintenance/SKILL.md` before changing code, tests, manifests, or documentation.
- Also load `~/.agents/skills/sigmaos-universal-component-maintenance/SKILL.md` (universal rules for all SigmaOS repos).
- Also load `~/.agents/skills/sigmaos-engineering-principles-extended/SKILL.md` (domain-specific rules).
- Also load `.agents/skills/sigmaos-debian-mint-parity/SKILL.md`, `.agents/skills/sigmaos-testing-and-verification/SKILL.md`, and `.agents/skills/sigmaos-docs-wiki-and-security/SKILL.md`.
