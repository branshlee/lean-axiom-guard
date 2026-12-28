/-
  AxiomGuard.Report — Deterministic sorted JSON emission, symlink-safe atomic write, and vetted OS SHA-256 binding (T10).
  Zero custom cryptography (uses `/usr/bin/shasum -a 256` or `/usr/bin/sha256sum` on exact in-memory bytes; TOCTOU-free).
-/
import AxiomGuard.Policy
import AxiomGuard.Dependency

namespace AxiomGuard

/-- Maximum generated report byte size (4 MiB per specification §6). -/
def maxReportBytes : Nat := 4 * 1024 * 1024

/-- Per-target verdict entry in the deterministic audit report (specification §5). -/
structure TargetVerdict where
  targetName : String
  found : Bool
  status : String
  collectedAxioms : Array String
  unauthorizedAxioms : Array String
  errorDetail : Option String
  deriving Repr

/-- Top-level audit report bound to toolchain, policy, targets, loaded modules, and environment identity. -/
structure AuditReport where
  schemaVersion : Nat
  toolVersion : String
  leanVersion : String
  leanToolchain : String
  loadedModules : Array String
  policySha256 : String
  targetsSha256 : String
  environmentManifestSha256 : String
  expectedTargetCount : Nat
  auditedTargetCount : Nat
  overallStatus : String
  exitCode : ExitCode
  results : Array TargetVerdict
  errorSummary : Option String
  deriving Repr

/-- Compute lowercase 64-hex SHA-256 over exact in-memory bytes via OS `shasum` or `sha256sum` (zero custom crypto, TOCTOU-free). -/
def sha256BytesSystem (data : ByteArray) : IO String := do
  let (cmd, args) ←
    if (← (System.FilePath.mk "/usr/bin/shasum").pathExists) then
      pure ("/usr/bin/shasum", #["-a", "256"])
    else if (← (System.FilePath.mk "/usr/bin/sha256sum").pathExists) then
      pure ("/usr/bin/sha256sum", #[])
    else
      throw <| IO.userError "Neither /usr/bin/shasum nor /usr/bin/sha256sum is available"
  let child ← IO.Process.spawn {
    cmd := cmd
    args := args
    stdin := .piped
    stdout := .piped
    stderr := .piped
  }
  let (stdin, child) ← child.takeStdin
  stdin.write data
  stdin.flush
  drop stdin
  let stdout ← child.stdout.readToEnd
  let stderr ← child.stderr.readToEnd
  let rc ← child.wait
  if rc != 0 then
    throw <| IO.userError s!"{cmd} failed (rc={rc}): {stderr}"
  let digest := (stdout.trimAscii.toString.splitOn " ").headD ""
  if digest.length != 64 then
    throw <| IO.userError s!"Unexpected {cmd} output: '{stdout}'"
  return digest
where
  drop {α : Type} (_ : α) : IO Unit := pure ()

private def hexDigit (n : Nat) : Char :=
  if n < 10 then Char.ofNat (48 + n) else Char.ofNat (87 + n)

/-- Strict RFC 8259 JSON string escaping. -/
def jsonEscapeString (s : String) : String :=
  Id.run do
    let mut out : Array Char := #['"']
    for c in s.toList do
      match c with
      | '"' => out := out.push '\\' |>.push '"'
      | '\\' => out := out.push '\\' |>.push '\\'
      | '\n' => out := out.push '\\' |>.push 'n'
      | '\r' => out := out.push '\\' |>.push 'r'
      | '\t' => out := out.push '\\' |>.push 't'
      | _ =>
        let v := c.toNat
        if v < 0x20 then
          out := out.push '\\' |>.push 'u' |>.push '0' |>.push '0'
            |>.push (hexDigit ((v / 16) % 16)) |>.push (hexDigit (v % 16))
        else
          out := out.push c
    out := out.push '"'
    return String.ofList out.toList

private def jsonStringArray (xs : Array String) : String :=
  let inner := String.intercalate ", " (xs.toList.map jsonEscapeString)
  s!"[{inner}]"

private def jsonOptString : Option String → String
  | none => "null"
  | some s => jsonEscapeString s

private def renderTargetVerdict (v : TargetVerdict) : String :=
  String.intercalate "\n" [
    "    {",
    s!"      \"collected_axioms\": {jsonStringArray v.collectedAxioms},",
    s!"      \"error_detail\": {jsonOptString v.errorDetail},",
    s!"      \"found\": {if v.found then "true" else "false"},",
    s!"      \"status\": {jsonEscapeString v.status},",
    s!"      \"target_name\": {jsonEscapeString v.targetName},",
    s!"      \"unauthorized_axioms\": {jsonStringArray v.unauthorizedAxioms}",
    "    }"
  ]

/-- Deterministically serialize `AuditReport` with sorted object keys, sorted `loaded_modules`, and sorted `results`. -/
def renderAuditReportJson (rep : AuditReport) : String :=
  let sortedMods := rep.loadedModules.qsort (· < ·)
  let sortedResults := rep.results.qsort (fun a b => a.targetName < b.targetName)
  let renderedResults :=
    if sortedResults.isEmpty then "[]"
    else
      "[\n" ++ String.intercalate ",\n" (sortedResults.toList.map renderTargetVerdict) ++ "\n  ]"
  String.intercalate "\n" [
    "{",
    s!"  \"audited_target_count\": {rep.auditedTargetCount},",
    s!"  \"environment_manifest_sha256\": {jsonEscapeString rep.environmentManifestSha256},",
    s!"  \"error_summary\": {jsonOptString rep.errorSummary},",
    s!"  \"exit_code\": {rep.exitCode.toUInt32},",
    s!"  \"expected_target_count\": {rep.expectedTargetCount},",
    s!"  \"lean_toolchain\": {jsonEscapeString rep.leanToolchain},",
    s!"  \"lean_version\": {jsonEscapeString rep.leanVersion},",
    s!"  \"loaded_modules\": {jsonStringArray sortedMods},",
    s!"  \"overall_status\": {jsonEscapeString rep.overallStatus},",
    s!"  \"policy_sha256\": {jsonEscapeString rep.policySha256},",
    s!"  \"results\": {renderedResults},",
    s!"  \"schema_version\": {rep.schemaVersion},",
    s!"  \"targets_sha256\": {jsonEscapeString rep.targetsSha256},",
    s!"  \"tool_version\": {jsonEscapeString rep.toolVersion}",
    "}\n"
  ]

/-- Symlink-safe atomic write via `/usr/bin/mktemp` (`O_CREAT|O_EXCL|O_NOFOLLOW`, `0600`) -> flush -> rename (`F-R2-IR-06`). -/
def writeReportAtomic (reportPath : System.FilePath) (rep : AuditReport) : IO Unit := do
  let content := renderAuditReportJson rep
  let bytes := content.toUTF8
  if bytes.size > maxReportBytes then
    throw <| IO.userError s!"Report size {bytes.size} exceeds max_report_bytes={maxReportBytes}"

  -- 1. Reject symlink destination path
  let existingMeta? ← (reportPath.symlinkMetadata).toBaseIO
  match existingMeta? with
  | .ok md =>
    if md.type == .symlink then
      throw <| IO.userError s!"Refusing to overwrite symlink report path: '{reportPath}'"
    if md.type != .file then
      throw <| IO.userError s!"Refusing to overwrite non-regular report path: '{reportPath}'"
  | .error _ => pure ()

  -- 2. Verify parent directory exists and is a non-symlink directory
  let parentDir := reportPath.parent.getD (System.FilePath.mk ".")
  let pmd ← parentDir.symlinkMetadata
  if pmd.type != .dir then
    throw <| IO.userError s!"Report parent path must be a non-symlink directory: '{parentDir}'"

  -- 3. Atomically create a fresh unpredictable 0600 temp file in parentDir (O_CREAT|O_EXCL|O_NOFOLLOW)
  let mktempCmd :=
    if (← (System.FilePath.mk "/usr/bin/mktemp").pathExists) then "/usr/bin/mktemp"
    else "/bin/mktemp"
  let tmpl := s!"{parentDir}/.guard-report.XXXXXXXX"
  let mkOut ← IO.Process.output { cmd := mktempCmd, args := #[tmpl] }
  if mkOut.exitCode != 0 then
    throw <| IO.userError s!"Failed creating exclusive temp report file in '{parentDir}': {mkOut.stderr}"
  let tmpPath := System.FilePath.mk mkOut.stdout.trimAscii.toString
  let tmd ← tmpPath.symlinkMetadata
  if tmd.type != .file then
    throw <| IO.userError s!"Temp report path is not a regular file: '{tmpPath}'"

  try
    let h ← IO.FS.Handle.mk tmpPath IO.FS.Mode.write
    h.write bytes
    h.flush
    IO.FS.rename tmpPath reportPath
  catch e =>
    let _ ← (IO.FS.removeFile tmpPath).toBaseIO
    throw e

end AxiomGuard
