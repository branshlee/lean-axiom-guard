# Changelog

## [0.1.0] - 2026-12-28
- Initial standalone release targeting `leanprover/lean4:v4.30.0` (Lake 5.0.0, zero external Lake dependencies).
- Fail-closed CLI (`guard`) collecting transitive kernel axioms via `Lean.collectAxioms` with strict default-deny JSON policies.
- Strict exit code semantics: `0` (PASS), `1` (REJECT: unauthorized axiom), `2` (ERROR: operational/policy/target/IO failure, strict `ERROR > REJECT > PASS` precedence).
- Deterministic JSON reports cryptographically bound to raw `policy_sha256`, `targets_sha256`, `loaded_modules`, and `environment_manifest_sha256`, written atomically via symlink-safe exclusive temp files (`mktemp`) with pre-read `<= 256 KiB` input bounds.
- 27-case automated functional and adversarial CLI test suite (`scripts/run_at40_at42_tests.py`).
