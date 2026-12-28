# Security Policy — `lean-axiom-guard`

## Scope
`lean-axiom-guard` inspects compiled Lean 4 `.olean` environments via `Lean.collectAxioms` against a strict default-deny JSON policy.

## Execution Boundary
Building untrusted Lean 4 projects executes arbitrary Lakefile scripts, macros, and metaprogramming. Always build and audit untrusted projects inside an isolated, unprivileged, network-disabled sandbox or container with CPU, memory, and wall-clock limits.

## Reporting
Please report security or soundness issues via the repository's private security advisory channel once published.
