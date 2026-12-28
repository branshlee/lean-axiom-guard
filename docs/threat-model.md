# Threat Model — `lean-axiom-guard` v0.1.0

## 1. Security Objective
Provide a fail-closed, machine-verifiable check that every declared Lean 4 target theorem depends ONLY on explicitly policy-authorized axioms on `leanprover/lean4:v4.30.0`, while refusing to hide missing targets, stale reports, version drift, or operational errors behind exit code `0`.

## 2. Threats Addressed
| Threat | Attack / Failure Vector | Mitigation |
| :--- | :--- | :--- |
| **LG-TH-01** | Hidden `sorry` or custom `axiom` introduced directly or transitively across imported modules | Full transitive closure via `Lean.collectAxioms`; default-deny policy rejects `sorryAx` and any unlisted axiom with exit `1`. |
| **LG-TH-02** | `native_decide` compiler trust escape | Verified empirically on Lean 4.30.0 to emit `<decl>._native.native_decide.ax_1_1`; default-deny rejects automatically unless explicitly authorized. |
| **LG-TH-03** | Vacuous pass via empty targets, misspelled/missing target, duplicate target, or silent build failure | Strict non-empty target validation, exact `Environment.find?` theorem presence check, `audited_target_count == expected_target_count`, exit `2` (`ERROR`) on any defect. |
| **LG-TH-04** | Stale/replayed audit report or policy/toolchain tampering | Report cryptographically binds `policy_sha256`, `targets_sha256`, `loaded_modules`, `environment_manifest_sha256`, `lean_version`, and `lean_toolchain`; never trusts pre-generated reports. |
| **LG-TH-05** | Wildcard or ambiguous policy smuggling / oversized input DoS | Wildcards, globs, unknown JSON fields, duplicate keys, floats, unknown schema versions, implicit "all standard axioms", and inputs `> 256 KiB` are hard-rejected (`exit 2`). |
| **LG-TH-06** | Symlink clobbering or partial report write | Report written atomically via exclusive temporary file (`mktemp`) and atomic rename; write failure exits `2`. |

## 3. Explicit Out-of-Scope Threats
1. **Build-Time & Macro Code Execution:** Running `lake build` on an untrusted repository executes arbitrary Lean metaprogramming, Lakefile scripts, and C FFI. **Must** be isolated in a separate container/VM without credentials or private mounts.
2. **Runtime Override Attributes (`@[implemented_by]`, `@[extern]`, `unsafe`):** `Lean.collectAxioms` inspects kernel proof terms; runtime execution overrides that do not alter kernel proof terms are outside its detection boundary.
3. **Lean Kernel Bugs & Compiler/OS Supply Chain:** `lean-axiom-guard` trusts the pinned Lean 4.30.0 kernel and `.olean` loader; it is not an independent external proof checker.
4. **Specification Validity:** A theorem with `0` axioms can still state a trivial or vacuously true proposition (`False → P`). Human semantic review remains mandatory.
