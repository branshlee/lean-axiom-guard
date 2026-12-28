/-
  AxiomGuard.Main — Complete fail-closed CLI for `lean-axiom-guard` v0.1.0 (T10).
  Usage:
    guard audit --policy <policy.json> --targets <targets.json> --report <report.json>
                [--module <ModuleName> ...] [--search-path <dir> ...]
  Fixed exit codes: 0 = PASS, 1 = REJECT, 2 = ERROR (precedence: ERROR > REJECT > PASS).
-/
import Lean
import AxiomGuard.Policy
import AxiomGuard.Dependency
import AxiomGuard.Report

open AxiomGuard

private structure CliOptions where
  policyPath : System.FilePath
  targetsPath : System.FilePath
  reportPath : System.FilePath
  extraModules : Array String
  extraSearchPaths : Array System.FilePath

private def parseCliArgs (args : List String) : Except String CliOptions := do
  match args with
  | "audit" :: rest =>
    let mut policyPath : Option System.FilePath := none
    let mut targetsPath : Option System.FilePath := none
    let mut reportPath : Option System.FilePath := none
    let mut extraModules : Array String := #[]
    let mut extraSearchPaths : Array System.FilePath := #[]
    let mut cur := rest
    while !cur.isEmpty do
      match cur with
      | "--policy" :: p :: tail =>
        if policyPath.isSome then throw "Duplicate --policy flag"
        policyPath := some (System.FilePath.mk p)
        cur := tail
      | "--targets" :: t :: tail =>
        if targetsPath.isSome then throw "Duplicate --targets flag"
        targetsPath := some (System.FilePath.mk t)
        cur := tail
      | "--report" :: r :: tail =>
        if reportPath.isSome then throw "Duplicate --report flag"
        reportPath := some (System.FilePath.mk r)
        cur := tail
      | "--module" :: m :: tail =>
        let valid ← validateLeanNameString m "--module"
        if !extraModules.contains valid then
          extraModules := extraModules.push valid
        cur := tail
      | "--search-path" :: sp :: tail =>
        extraSearchPaths := extraSearchPaths.push (System.FilePath.mk sp)
        cur := tail
      | flag :: _ =>
        throw s!"Unknown or incomplete CLI argument: '{flag}'"
      | [] => break
    let some p := policyPath | throw "Missing required --policy <file>"
    let some t := targetsPath | throw "Missing required --targets <file>"
    let some r := reportPath | throw "Missing required --report <file>"
    return {
      policyPath := p
      targetsPath := t
      reportPath := r
      extraModules := extraModules
      extraSearchPaths := extraSearchPaths
    }
  | _ =>
    throw "Usage: guard audit --policy <policy.json> --targets <targets.json> --report <report.json> [--module <ModuleName> ...] [--search-path <dir> ...]"

/-- Pre-allocation bounded regular-file reader (rejects symlinks, non-regular files, and >256 KiB before reading; F-R2-IR-07). -/
private def readBoundedFile (path : System.FilePath) (label : String) : IO ByteArray := do
  let md ← path.symlinkMetadata
  if md.type == .symlink then
    throw <| IO.userError s!"{label} must not be a symlink: '{path}'"
  if md.type != .file then
    throw <| IO.userError s!"{label} must be a regular file: '{path}'"
  if md.byteSize > maxInputJsonBytes.toUInt64 then
    throw <| IO.userError s!"{label} size {md.byteSize} exceeds max_bytes={maxInputJsonBytes}"
  let h ← IO.FS.Handle.mk path IO.FS.Mode.read
  let mut acc := ByteArray.empty
  let chunkSize : USize := 16384
  while true do
    let chunk ← h.read chunkSize
    if chunk.isEmpty then
      break
    if acc.size + chunk.size > maxInputJsonBytes then
      throw <| IO.userError s!"{label} grew past max_bytes={maxInputJsonBytes} during bounded read"
    acc := acc ++ chunk
  return acc

private def mergeUniqueModules (a b : Array String) : Except String (Array String) := do
  let mut out := a
  for m in b do
    if !out.contains m then
      out := out.push m
  if out.size > maxModulesCount then
    throw s!"Total module count {out.size} exceeds max_modules={maxModulesCount}"
  return out.qsort (· < ·)

private def makeErrorReport
    (loadedModules : Array String)
    (policySha targetsSha envSha : String)
    (expectedCount auditedCount : Nat)
    (results : Array TargetVerdict)
    (errMsg : String) : AuditReport :=
  {
    schemaVersion := 1
    toolVersion := expectedToolVersion
    leanVersion := Lean.versionString
    leanToolchain := expectedLeanToolchain
    loadedModules := loadedModules
    policySha256 := policySha
    targetsSha256 := targetsSha
    environmentManifestSha256 := envSha
    expectedTargetCount := expectedCount
    auditedTargetCount := auditedCount
    overallStatus := "ERROR"
    exitCode := .error
    results := results
    errorSummary := some errMsg
  }

def main (args : List String) : IO UInt32 := do
  let opts ←
    match parseCliArgs args with
    | .ok o => pure o
    | .error e =>
      IO.eprintln s!"[ERROR] {e}"
      return ExitCode.error.toUInt32

  let zeroSha := String.ofList (List.replicate 64 '0')

  -- 1. Enforce exact Lean runtime version pin (4.30.0)
  if Lean.versionString != expectedLeanVersionString then
    let msg := s!"Lean runtime version mismatch: runtime='{Lean.versionString}', expected='{expectedLeanVersionString}'"
    IO.eprintln s!"[ERROR] {msg}"
    let _ ← (writeReportAtomic opts.reportPath (makeErrorReport #[] zeroSha zeroSha zeroSha 0 0 #[] msg)).toBaseIO
    return ExitCode.error.toUInt32

  -- 2. Read raw bytes of policy & targets (bounded <= 256 KiB before reading) and compute TOCTOU-free SHA-256
  let policyBytes ←
    try readBoundedFile opts.policyPath "policy"
    catch e =>
      let msg := s!"Failed reading policy: {e}"
      IO.eprintln s!"[ERROR] {msg}"
      let _ ← (writeReportAtomic opts.reportPath (makeErrorReport #[] zeroSha zeroSha zeroSha 0 0 #[] msg)).toBaseIO
      return ExitCode.error.toUInt32

  let policySha ←
    try sha256BytesSystem policyBytes
    catch e =>
      IO.eprintln s!"[ERROR] Failed hashing policy: {e}"
      return ExitCode.error.toUInt32

  let targetsBytes ←
    try readBoundedFile opts.targetsPath "targets"
    catch e =>
      let msg := s!"Failed reading targets: {e}"
      IO.eprintln s!"[ERROR] {msg}"
      let _ ← (writeReportAtomic opts.reportPath (makeErrorReport #[] policySha zeroSha zeroSha 0 0 #[] msg)).toBaseIO
      return ExitCode.error.toUInt32

  let targetsSha ←
    try sha256BytesSystem targetsBytes
    catch e =>
      IO.eprintln s!"[ERROR] Failed hashing targets: {e}"
      return ExitCode.error.toUInt32

  -- 3. Strict closed-schema parsing (no duplicate keys, no floats, no wildcards, no unknown fields)
  let policy ←
    match parsePolicyBytes policyBytes with
    | .ok p => pure p
    | .error e =>
      let msg := s!"Policy validation failed: {e}"
      IO.eprintln s!"[ERROR] {msg}"
      let _ ← (writeReportAtomic opts.reportPath (makeErrorReport #[] policySha targetsSha zeroSha 0 0 #[] msg)).toBaseIO
      return ExitCode.error.toUInt32

  let manifest ←
    match parseTargetsBytes targetsBytes with
    | .ok m => pure m
    | .error e =>
      let msg := s!"Targets validation failed: {e}"
      IO.eprintln s!"[ERROR] {msg}"
      let _ ← (writeReportAtomic opts.reportPath (makeErrorReport #[] policySha targetsSha zeroSha 0 0 #[] msg)).toBaseIO
      return ExitCode.error.toUInt32

  match validatePolicyTargetsConsistency policy manifest with
  | .ok () => pure ()
  | .error e =>
    let msg := s!"Policy/targets cross-check failed: {e}"
    IO.eprintln s!"[ERROR] {msg}"
    let _ ← (writeReportAtomic opts.reportPath (makeErrorReport #[] policySha targetsSha manifest.environmentManifestSha256 manifest.targets.size 0 #[] msg)).toBaseIO
    return ExitCode.error.toUInt32

  let allModules ←
    match mergeUniqueModules manifest.modules opts.extraModules with
    | .ok ms => pure ms
    | .error e =>
      let msg := s!"Module list validation failed: {e}"
      IO.eprintln s!"[ERROR] {msg}"
      let _ ← (writeReportAtomic opts.reportPath (makeErrorReport #[] policySha targetsSha manifest.environmentManifestSha256 manifest.targets.size 0 #[] msg)).toBaseIO
      return ExitCode.error.toUInt32

  -- 4. Load Lean 4.30.0 environment from compiled .olean modules
  let env ←
    try loadAuditEnvironment allModules opts.extraSearchPaths
    catch e =>
      let msg := s!"Failed loading Lean environment modules {allModules.toList}: {e}"
      IO.eprintln s!"[ERROR] {msg}"
      let _ ← (writeReportAtomic opts.reportPath (makeErrorReport allModules policySha targetsSha manifest.environmentManifestSha256 manifest.targets.size 0 #[] msg)).toBaseIO
      return ExitCode.error.toUInt32

  -- 5. Audit EVERY declared target in sorted order; preserve BOTH REJECT and ERROR details (ERROR > REJECT > PASS)
  let sortedTargets := manifest.targets.qsort (· < ·)
  let mut verdicts : Array TargetVerdict := #[]
  let mut auditedCount : Nat := 0
  let mut hasError : Bool := false
  let mut hasReject : Bool := false
  let mut errorMessages : Array String := #[]

  for targetStr in sortedTargets do
    let res ←
      try collectTargetAxioms env targetStr
      catch e =>
        pure {
          targetName := targetStr
          found := false
          collectedAxioms := #[]
          errorDetail := some s!"Exception collecting axioms for {targetStr}: {e}"
        }
    match res.errorDetail with
    | some err =>
      hasError := true
      errorMessages := errorMessages.push err
      verdicts := verdicts.push {
        targetName := targetStr
        found := res.found
        status := "ERROR"
        collectedAxioms := res.collectedAxioms
        unauthorizedAxioms := #[]
        errorDetail := some err
      }
    | none =>
      auditedCount := auditedCount + 1
      let unauthorized := findUnauthorizedAxioms policy targetStr res.collectedAxioms
      if !unauthorized.isEmpty then
        hasReject := true
        verdicts := verdicts.push {
          targetName := targetStr
          found := true
          status := "REJECT"
          collectedAxioms := res.collectedAxioms
          unauthorizedAxioms := unauthorized
          errorDetail := none
        }
      else
        verdicts := verdicts.push {
          targetName := targetStr
          found := true
          status := "PASS"
          collectedAxioms := res.collectedAxioms
          unauthorizedAxioms := #[]
          errorDetail := none
        }

  if auditedCount != sortedTargets.size then
    hasError := true
    errorMessages := errorMessages.push s!"Partial audit detected: audited={auditedCount} != expected={sortedTargets.size}"

  let finalCode : ExitCode :=
    if hasError then .error
    else if hasReject then .reject
    else .pass

  let report : AuditReport := {
    schemaVersion := 1
    toolVersion := expectedToolVersion
    leanVersion := Lean.versionString
    leanToolchain := expectedLeanToolchain
    loadedModules := allModules
    policySha256 := policySha
    targetsSha256 := targetsSha
    environmentManifestSha256 := manifest.environmentManifestSha256
    expectedTargetCount := sortedTargets.size
    auditedTargetCount := auditedCount
    overallStatus := finalCode.toStatusString
    exitCode := finalCode
    results := verdicts
    errorSummary :=
      if errorMessages.isEmpty then none
      else some (String.intercalate "; " errorMessages.toList)
  }

  -- 6. Write report atomically (symlink-safe); write failure MUST force exit 2 (ERROR)
  try
    writeReportAtomic opts.reportPath report
  catch e =>
    IO.eprintln s!"[ERROR] Failed writing report '{opts.reportPath}': {e}"
    return ExitCode.error.toUInt32

  return finalCode.toUInt32
