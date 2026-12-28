# `lean-axiom-guard` v0.1.0 — Technical Specification

- **Version:** `0.1.0`
- **License:** `MIT OR Apache-2.0`
- **Pinned Toolchain:** `leanprover/lean4:v4.30.0` (`Lake 5.0.0`, zero external Lake dependencies)

---

## 1. Scope, Purpose & Explicit Non-Goals

`lean-axiom-guard` audits the transitive proof-axiom dependencies of an explicitly enumerated set of Lean 4 declarations against a strict, default-deny JSON authorization policy on a locked Lean 4 toolchain.

### Explicit Non-Goals
- **NOT** a replacement for the Lean 4 kernel or type checker.
- **NOT** cross-version compatible across arbitrary Lean releases (strictly pinned to `leanprover/lean4:v4.30.0` for v0.1).
- **DOES NOT** prove that a theorem statement matches user intent or real-world specifications.
- **DOES NOT** guarantee that building an untrusted Lean project / Lakefile / macro / tactic executes without side effects.
- **NEVER** emits marketing slogans such as `"0 axioms"` or `"all theorems verified correct"`; reports strictly state verified transitive axiom sets relative to the declared policy and environment identity.

---

## 2. Locked Toolchain & Empirically Verified Lean 4.30.0 APIs

Verified **100% offline** via direct absolute `leanprover--lean4---v4.30.0/bin/{lean,lake}` binaries under `/usr/bin/sandbox-exec -p '(version 1)(allow default)(deny network*)'`:

- **Toolchain Pin (`lean-toolchain`):** `leanprover/lean4:v4.30.0`
- **Measured Compiler:** `Lean (version 4.30.0, arm64-apple-darwin24.6.0, commit d024af099ca4bf2c86f649261ebf59565dc8c622, Release)`
- **Measured Build Tool:** `Lake version 5.0.0-src+d024af0 (Lean version 4.30.0)`
- **Verified Lean API Signatures:**
  - `@Lean.collectAxioms : {m : Type → Type} → [Monad m] → [Lean.MonadEnv m] → Lean.Name → m (Array Lean.Name)` (available via `import Lean` / `import Lean.Util.CollectAxioms`; note `Lean.CollectAxioms.collect` is NOT exported in 4.30.0).
  - `@Lean.importModules : Array Lean.Import → Lean.Options → optParam UInt32 0 → optParam (Array System.FilePath) #[] → optParam Bool false → optParam Bool false → optParam Lean.OLeanLevel Lean.OLeanLevel.private → optParam (Lean.NameMap Lean.ImportArtifacts) ∅ → IO Lean.Environment`
  - `@Lean.initSearchPath : System.FilePath → optParam Lean.SearchPath ∅ → IO Unit`
  - `@Lean.findSysroot : optParam String "lean" → IO System.FilePath`
  - `@Lean.Environment.find? : Lean.Environment → Lean.Name → optParam Bool false → Option Lean.ConstantInfo`
  - `Lean.Json.parse : String → Except String Lean.Json`

### Empirical `Lean.collectAxioms` Matrix Measured on `Lean 4.30.0`

| Synthetic Probe Theorem | Proof Mechanism | Measured `Lean.collectAxioms` Output on `4.30.0` | Default-Deny Policy Outcome |
| :--- | :--- | :--- | :--- |
| `t_pure` | Definitional `rfl` | `[]` | `PASS` (no axioms required) |
| `t_propext` | `propext` | `[propext]` | `PASS` iff `propext` explicitly allowed; else `REJECT` |
| `t_sorry` | `by sorry` | `[sorryAx]` | `REJECT` (`sorryAx` forbidden) |
| `t_native` | `by native_decide` | `[t_native._native.native_decide.ax_1_1]` | **`REJECT`** (Lean 4.30.0 synthesizes a per-declaration local trusted-compiler axiom rather than `Lean.ofReduceBool`; default-deny rejects automatically) |
| `t_custom` | Custom `axiom customBadAx : False` | `[customBadAx]` | `REJECT` |
| `t_transitive` | Indirect dependence on `t_custom` | `[customBadAx]` | `REJECT` (transitive closure caught) |

---

## 3. CLI Contract & Fixed Exit Codes

```text
guard audit --policy <policy.json> --targets <targets.json> --report <report.json> [--module <ModuleName> ...] [--search-path <dir> ...]
```

### Fixed Exit Codes (Fail-Closed)

| Exit Code | Status | Semantics |
| :---: | :--- | :--- |
| **`0`** | `PASS` | Every declared target exists in the loaded Lean environment, transitive axiom collection succeeded for 100% of targets, every collected axiom is explicitly authorized for that target by the policy, and the deterministic report was written and flushed cleanly. |
| **`1`** | `REJECT` | All inputs/environment checks succeeded and all targets were audited, **and** >=1 target depends on >=1 unauthorized axiom (including `sorryAx` or `*.native_decide.ax_*`). |
| **`2`** | `ERROR` | Any operational/structural failure: invalid CLI args, unreadable/oversized/malformed JSON, unknown schema version or unknown fields, duplicate keys/targets/axioms, toolchain version mismatch (`!= leanprover/lean4:v4.30.0`), missing or non-theorem target declaration, empty target list, module load/build error, partial audit, or report write failure. |

- **Severity Precedence:** If both a policy violation (`REJECT`) and any operational/target error (`ERROR`) occur in the same run, BOTH details MUST be preserved in the report and the process MUST exit **`2` (`ERROR`)** — never downgraded to `1` or `0`.
- **No Pre-Generated Report Trust:** `guard` never accepts pre-computed axiom lists or cached audit reports as valid input (`AT42`).

---

## 4. Strict Policy & Target File Schemas (Closed, Default-Deny)

### 4.1 Policy File (`--policy <file>`)
Strict JSON (`max_bytes = 262,144`, `max_depth = 16`, zero duplicate keys, zero unknown fields, zero floats):
- `schema_version`: exact integer `1` (unknown version -> exit `2`).
- `tool_version`: exact semver string `"0.1.0"`.
- `lean_toolchain`: exact string `"leanprover/lean4:v4.30.0"` (mismatch with runtime `Lean.versionString` -> exit `2`).
- `default_policy`: exact const `"DENY"` (no default-allow mode).
- `global_allowed_axioms`: array of exact fully-qualified Lean `Name` strings (may be `[]`; wildcards `*`, prefix globs, regexes, and duplicates are **PROHIBITED** -> exit `2`; standard axioms like `propext`, `Quot.sound`, `Classical.choice` are **NOT** implicitly trusted unless explicitly listed and justified).
- `per_target_allowed_axioms`: object mapping exact fully-qualified target declaration name -> array of additional explicitly authorized axiom names for that target only (no wildcards; keys must exist in `--targets` list).
- `forbidden_axioms`: optional explicit denylist (e.g., `["sorryAx"]`) that overrides any allowlist if ever contradicted (conflict -> exit `2` configuration error).
- `assumptions_note`: required non-empty human-readable justification string documenting why each listed axiom is trusted.

### 4.2 Target File (`--targets <file>`)
Strict JSON (`max_bytes = 262,144`, zero duplicate keys, zero unknown fields):
- `schema_version`: exact integer `1`.
- `modules`: non-empty array of Lean module names to import (`1..128` unique entries, valid Lean identifier syntax).
- `targets`: non-empty array of exact fully-qualified declaration names (`1..4,096` unique entries). Empty list, duplicate target, or target absent from the loaded `Environment` -> exit `2` (`ERROR`, `AT41`).
- `environment_manifest_sha256`: 64-hex SHA-256 digest binding the frozen source + `lean-toolchain` + `lake-manifest.json` + `.olean` build inputs (explicitly documented: source digest alone does NOT prove compiler/build-environment integrity).

---

## 5. Deterministic Machine-Verifiable Audit Report (`--report <file>`)

Written atomically (temp file in target directory -> flush -> rename; write failure -> exit `2`):
- `schema_version`: `1`
- `tool_version`: `"0.1.0"`
- `lean_version`: runtime `Lean.versionString` (`"4.30.0"`)
- `lean_toolchain`: `"leanprover/lean4:v4.30.0"`
- `loaded_modules`: canonically sorted list of ALL Lean modules loaded into `Lean.Environment` (union of `targets.modules` and any CLI `--module` flags, ensuring CLI module overrides are always explicitly bound in the report)
- `policy_sha256`: TOCTOU-free SHA-256 of exact in-memory raw policy input bytes
- `targets_sha256`: TOCTOU-free SHA-256 of exact in-memory raw targets input bytes
- `environment_manifest_sha256`: format-validated (`^[0-9a-f]{64}$`) and echoed from `--targets` (caller-supplied build-environment digest; `guard` validates format and echoes it into the report without independently hashing `.olean` files or proving external build-environment integrity).
- `expected_target_count`: exact integer count from `--targets`
- `audited_target_count`: exact integer count actually audited (must equal `expected_target_count` for `PASS`/`REJECT`; mismatch -> `ERROR`)
- `overall_status`: `"PASS"` | `"REJECT"` | `"ERROR"`
- `exit_code`: `0` | `1` | `2`
- `results`: array sorted strictly lexicographically by `target_name` (independent of hash/map traversal order), each containing:
  - `target_name`, `found: bool`, `status`, `collected_axioms` (lexicographically sorted), `unauthorized_axioms` (lexicographically sorted), `error_detail: string | null`.

---

## 6. Resource Limits & Sandboxing Boundaries

- **Parser & Input Bounds:** `max_policy_bytes = 256 KiB`, `max_targets_bytes = 256 KiB`, `max_targets = 4,096`, `max_modules = 128`, `max_axiom_name_bytes = 256`.
- **Execution Time & Output Bounds (v0.1.0 Enforcement):** Recommended audit timeout `60 s`, max report bytes `4 MiB`.
- **Honest Host Isolation Disclosure:** Building untrusted Lean projects executes arbitrary Lakefile/macro/tactic code. Audit execution MUST run offline in a separate unprivileged sandbox without private mounts or credentials. On the verified macOS arm64 host (`leanprover/lean4:v4.30.0`), testing is restricted strictly to independent synthetic fixtures; Linux container isolation has not been verified in v0.1.0.
