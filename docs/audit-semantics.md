# Audit Semantics — `lean-axiom-guard` v0.1

## 1. Exact Transitive Axiom Collection (`Lean 4.30.0`)
For each target `T` declared in `--targets`:
1. Verify `env.find? T` returns `some (.thmInfo _)` (a Lean theorem declaration). If `none` (missing) or any non-theorem declaration (`axiom`, `def`, etc.), record `status = "ERROR"` and force overall exit code `2`.
2. Execute `Lean.collectAxioms T` inside the loaded `Lean.Environment` to obtain the exact transitive `Array Lean.Name` of axiom declarations referenced by `T`'s type and value.
3. Convert each `Lean.Name` via canonical `Name.toString` and deduplicate + sort lexicographically (`String.ord`), guaranteeing output order is completely independent of internal hash-set iteration order.
4. Compute `allowed(T) = global_allowed_axioms ∪ per_target_allowed_axioms.getD T ∅`.
5. Compute `unauthorized(T) = collected(T) \ allowed(T)`.
   - If `unauthorized(T)` is empty -> target status `PASS`.
   - If `unauthorized(T)` is non-empty -> target status `REJECT`.

## 2. Empirical Special Mechanics on `leanprover/lean4:v4.30.0`
- **`rfl` / pure definitional proofs:** `collected = []` -> `PASS`.
- **`propext` / `Quot.sound` / `Classical.choice`:** Appear verbatim as `"propext"`, `"Quot.sound"`, `"Classical.choice"`. None are implicitly allowed; policies MUST opt in explicitly and justify why in `assumptions_note`.
- **`sorry`:** Appears as `"sorryAx"` -> `REJECT` under default-deny (and explicitly forbidden in `forbidden_axioms`).
- **`native_decide`:** Empirically measured on Lean 4.30.0 to synthesize a declaration-scoped axiom `<decl>._native.native_decide.ax_1_1` -> automatically `REJECT` under default-deny because wildcards are prohibited.

## 3. Aggregate Verdict & Exit Code Rules
- Any operational, parse, version, missing-target, conflict, or write error -> `overall_status = "ERROR"`, exit **`2`** (takes strict precedence over `REJECT` and `PASS`).
- Otherwise, if any target has `status = "REJECT"` -> `overall_status = "REJECT"`, exit **`1`**.
- Otherwise, if `audited_target_count == expected_target_count > 0` and every target is `PASS` -> `overall_status = "PASS"`, exit **`0`**.
