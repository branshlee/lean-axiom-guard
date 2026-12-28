# Known Limitations — `lean-axiom-guard` v0.1.0

1. **Single Pinned Toolchain (`leanprover/lean4:v4.30.0`):** v0.1.0 is verified only against Lean `4.30.0` / Lake `5.0.0`. Running against a mismatched Lean toolchain fails closed with exit `2`.
2. **Kernel Proof Terms Only:** `Lean.collectAxioms` inspects kernel proof terms. It does **NOT** detect runtime-only escapes such as `@[implemented_by]`, `@[extern]`, `unsafe` IO definitions that are not referenced inside kernel proofs, or tampered Lean binaries outside the audited `.olean` closure.
3. **No Built-In OS Sandbox:** `lean-axiom-guard` does **NOT** provide container or kernel-namespace isolation itself. Untrusted projects MUST be built and audited inside an external unprivileged, offline container or VM with strict CPU, RAM, and wall-clock limits.
4. **Not a Semantic Proof Auditor:** Passing a policy audit proves only that the named theorems use no axioms outside the explicit allowlist on Lean 4.30.0 — NOT that definitions are bug-free, axioms are mutually consistent, or theorems capture the intended engineering property.
5. **Verified Platform Scope:** v0.1.0 is verified locally offline on `macOS arm64` (`leanprover/lean4:v4.30.0`) with 27 synthetic CLI test cases. Cross-platform Linux container isolation tests are not claimed in v0.1.0.
