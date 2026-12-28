/-
  AxiomGuard.Dependency — Real Lean 4.30.0 environment import & transitive axiom collection (T10).
  Uses Lean's official `Lean.initSearchPath`, `Lean.importModules`, `Lean.Environment.find?`, and
  `Lean.collectAxioms` inside `Lean.Core.CoreM`; zero mocked results, zero bare `elan` shim calls.
-/
import Lean
import Lean.Util.CollectAxioms

namespace AxiomGuard

/-- Canonical sorted transitive axiom result for a single declaration. -/
structure TargetAxiomResult where
  targetName : String
  found : Bool
  collectedAxioms : Array String
  errorDetail : Option String
  deriving Repr

/-- Convert a dotted string such as `"Tests.Allowed.addZeroRight"` into a `Lean.Name`. -/
def parseDottedLeanName (s : String) : Lean.Name :=
  (s.splitOn ".").foldl (init := Lean.Name.anonymous) fun acc part =>
    Lean.Name.str acc part

/-- Sort and deduplicate axiom names in deterministic UTF-8 lexicographical order. -/
def canonicalizeAxiomNames (names : Array Lean.Name) : Array String :=
  let sorted := (names.map Lean.Name.toString).qsort (· < ·)
  sorted.foldl (init := #[]) fun acc s =>
    if acc.back? == some s then acc else acc.push s

/-- Resolve Lean sysroot WITHOUT invoking bare `elan` shims when `LEAN_SYSROOT` is set. -/
def resolveLeanSysroot : IO System.FilePath := do
  match (← IO.getEnv "LEAN_SYSROOT") with
  | some p =>
    if !p.isEmpty then
      return System.FilePath.mk p
  | none => pure ()
  -- Fallback: resolve <sysroot> from explicit LEAN_BIN (<sysroot>/bin/lean or <sysroot>/bin)
  match (← IO.getEnv "LEAN_BIN") with
  | some bin =>
    if !bin.isEmpty then
      let bp := System.FilePath.mk bin
      let c1 := bp.parent.getD bp
      if (← (c1 / "lib" / "lean").pathExists) then
        return c1
      let c2 := c1.parent.getD c1
      if (← (c2 / "lib" / "lean").pathExists) then
        return c2
      return c2
  | none => pure ()
  Lean.findSysroot

/-- Split colon-separated search paths (e.g., `LEAN_PATH`). -/
private def splitSearchPathEnv (val : String) : List System.FilePath :=
  (val.splitOn ":").filterMap fun seg =>
    if seg.isEmpty then none else some (System.FilePath.mk seg)

/-- Initialize Lean search paths and load all requested modules into a single immutable `Lean.Environment`. -/
def loadAuditEnvironment (moduleNames : Array String) (extraSearchPaths : Array System.FilePath) : IO Lean.Environment := do
  let sysroot ← resolveLeanSysroot
  let envPaths : List System.FilePath :=
    match (← IO.getEnv "LEAN_PATH") with
    | some lp => splitSearchPathEnv lp
    | none => []
  let defaultLakeLib : System.FilePath := System.FilePath.mk ".lake/build/lib/lean"
  let lakeLibExists ← defaultLakeLib.pathExists
  let lakePaths : List System.FilePath := if lakeLibExists then [defaultLakeLib] else []
  let combinedPaths : Lean.SearchPath := extraSearchPaths.toList ++ envPaths ++ lakePaths
  Lean.initSearchPath sysroot combinedPaths
  let imports : Array Lean.Import := moduleNames.map fun m =>
    ({ module := parseDottedLeanName m } : Lean.Import)
  Lean.importModules imports {} 0

/-- Collect transitive axioms for a single target theorem declaration from a loaded `Lean.Environment`. -/
def collectTargetAxioms (env : Lean.Environment) (targetStr : String) : IO TargetAxiomResult := do
  let targetName := parseDottedLeanName targetStr
  match env.find? targetName with
  | none =>
    return {
      targetName := targetStr
      found := false
      collectedAxioms := #[]
      errorDetail := some s!"Target declaration not found in environment: {targetStr}"
    }
  | some (.thmInfo _) =>
    let ctx : Lean.Core.Context := { fileName := "<guard>", fileMap := default }
    let st : Lean.Core.State := { env := env }
    let (axioms, _) ← Lean.Core.CoreM.toIO (Lean.collectAxioms targetName) ctx st
    return {
      targetName := targetStr
      found := true
      collectedAxioms := canonicalizeAxiomNames axioms
      errorDetail := none
    }
  | some _ =>
    return {
      targetName := targetStr
      found := true
      collectedAxioms := #[]
      errorDetail := some s!"Target declaration is not a theorem (non-theorem rejected per spec §3): {targetStr}"
    }

end AxiomGuard
