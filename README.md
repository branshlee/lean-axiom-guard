# `lean-axiom-guard`

[![DOI](https://zenodo.org/badge/DOI/10.5281/zenodo.25734573.svg)](https://doi.org/10.5281/zenodo.25734573)

A standalone, fail-closed transitive axiom auditor for **Lean 4** (`leanprover/lean4:v4.30.0`, zero third-party Lake dependencies).

`lean-axiom-guard` loads compiled Lean 4 modules, walks the exact transitive kernel axiom closure of every declared target theorem via `Lean.collectAxioms`, enforces a strict default-deny JSON allowlist, and emits a deterministic, input-bound JSON audit report.

## Key Properties

- **Fail-Closed Default-Deny Policy:** Rejects `sorryAx`, custom axioms, transitive unauthorized axioms, and `native_decide` compiler-trust axioms (`<decl>._native.native_decide.ax_1_1` on Lean 4.30.0) unless explicitly authorized.
- **Strict Exit Codes (`ERROR > REJECT > PASS`):**
  - `0` (`PASS`): Every explicitly listed target theorem exists, is a theorem declaration, and depends only on policy-authorized axioms.
  - `1` (`REJECT`): Operational checks succeeded, and at least one target depends on an unauthorized or forbidden axiom.
  - `2` (`ERROR`): Missing/non-theorem target, empty or duplicate target list, malformed/duplicate-key/float/unknown-field/wildcard policy JSON, toolchain/schema mismatch, oversized input (`> 256 KiB`), module load failure, or report write failure.
- **Deterministic, Input-Bound Reports:** Reports sort targets and axioms canonically, bind raw input SHA-256 digests (`policy_sha256`, `targets_sha256`), record `loaded_modules`, echo `environment_manifest_sha256`, and write atomically via symlink-safe exclusive temporary files.
- **Zero Third-Party Dependencies:** Built purely on `leanprover/lean4:v4.30.0` (`Init` + `Lean`, `lake-manifest.json` has `0` external packages).

## Quick Start (Offline Build & Test)

```bash
# Build strictly offline with Lean 4.30.0
lake build

# Run the full 27-case functional & adversarial CLI test suite
python3 -B scripts/run_at40_at42_tests.py
```

Example CLI invocation:

```bash
cat > /tmp/targets.json << 'EOF'
{
  "schema_version": 1,
  "modules": ["Tests.Allowed"],
  "targets": [
    "Tests.Allowed.addZeroRight",
    "Tests.Allowed.propextExample"
  ],
  "environment_manifest_sha256": "0000000000000000000000000000000000000000000000000000000000000000"
}
EOF

.lake/build/bin/guard audit \
  --policy policies/example-policy.json \
  --targets /tmp/targets.json \
  --report /tmp/axiom-audit.report.json \
  --search-path .lake/build/lib/lean
```

Optional repeatable flags: `--module <ModuleName>` (merges additional modules into `loaded_modules`) and `--search-path <dir>`. Note that `environment_manifest_sha256` is caller-supplied inside `targets.json`; `guard` validates its 64-lowercase-hex format and echoes it into the report rather than independently hashing external build environments.

## Documentation

- [specification.md](specification.md) — CLI contract, closed policy/target schemas, exit codes, and report schema
- [docs/audit-semantics.md](docs/audit-semantics.md) — Exact transitive axiom collection and verdict rules on Lean 4.30.0
- [docs/threat-model.md](docs/threat-model.md) — Security objectives, covered threats, and explicit out-of-scope boundaries
- [docs/limitations.md](docs/limitations.md) — Explicit toolchain, kernel-proof boundary, and sandboxing limitations

## Explicit Non-Claims & Platform Verification Scope

- **NOT** a replacement for the Lean 4 kernel or an independent proof checker.
- **DOES NOT** prove that theorem statements match user intent or external specifications.
- **DOES NOT** detect runtime-only overrides (`@[implemented_by]`, `@[extern]`, `unsafe` IO definitions) that do not appear in kernel proof terms.
- **DOES NOT** provide built-in OS container isolation; untrusted Lean projects MUST be compiled and audited in an external network-disabled sandbox/container.
- **Verified Environment (v0.1.0):** Verified offline on `macOS arm64` and `Debian 13 Linux arm64` (under network-isolated `unshare --net` namespaces) with `leanprover/lean4:v4.30.0` (`Lake 5.0.0`), passing `17/17` Lake build jobs and `27/27` CLI tests on independent synthetic fixtures.

## Citation & Permanent Archive

- **v0.1.0 Permanent DOI (Zenodo):** [`10.5281/zenodo.25734573`](https://doi.org/10.5281/zenodo.25734573)
- **All-Versions Concept DOI:** [`10.5281/zenodo.25734572`](https://doi.org/10.5281/zenodo.25734572)
- See [CITATION.cff](CITATION.cff) for structured citation metadata.

## License

Dual-licensed under `MIT OR Apache-2.0` (see [LICENSE](LICENSE), [LICENSE-MIT](LICENSE-MIT), [LICENSE-APACHE](LICENSE-APACHE)).
