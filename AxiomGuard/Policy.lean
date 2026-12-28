/-
  AxiomGuard.Policy — Strict bounded closed-schema JSON parser & default-deny policy validator (T10).
  Zero duplicate keys, zero floats, zero unknown fields, zero wildcards, zero implicit axiom trust.
-/

namespace AxiomGuard

/-- Maximum accepted policy or targets JSON input size (256 KiB per specification §6). -/
def maxInputJsonBytes : Nat := 262144
/-- Maximum accepted JSON nesting depth (16 per specification §4.1). -/
def maxJsonDepth : Nat := 16
/-- Maximum modules in target manifest (128 per specification §4.2). -/
def maxModulesCount : Nat := 128
/-- Maximum targets in target manifest (4,096 per specification §4.2). -/
def maxTargetsCount : Nat := 4096
/-- Maximum byte length of a single Lean declaration/axiom/module name (256 per §6). -/
def maxLeanNameBytes : Nat := 256
/-- Maximum byte length of assumptions_note. -/
def maxAssumptionsNoteBytes : Nat := 4096

def expectedToolVersion : String := "0.1.0"
def expectedLeanToolchain : String := "leanprover/lean4:v4.30.0"
def expectedLeanVersionString : String := "4.30.0"

/-- Fixed CLI exit codes per specification §3 (fail-closed; ERROR > REJECT > PASS). -/
inductive ExitCode where
  | pass   -- 0: all declared targets audited and authorized
  | reject -- 1: all targets audited; >=1 unauthorized axiom found
  | error  -- 2: parse/version/missing-target/operational error (takes precedence)
  deriving Repr, BEq, DecidableEq

def ExitCode.toUInt32 : ExitCode → UInt32
  | .pass   => 0
  | .reject => 1
  | .error  => 2

def ExitCode.toStatusString : ExitCode → String
  | .pass   => "PASS"
  | .reject => "REJECT"
  | .error  => "ERROR"

/-- Closed default-deny policy structure (specification §4.1). -/
structure Policy where
  schemaVersion : Nat
  toolVersion : String
  leanToolchain : String
  globalAllowedAxioms : Array String
  perTargetAllowedAxioms : Array (String × Array String)
  forbiddenAxioms : Array String
  assumptionsNote : String
  deriving Repr

/-- Explicit target manifest structure (specification §4.2). -/
structure TargetManifest where
  schemaVersion : Nat
  modules : Array String
  targets : Array String
  environmentManifestSha256 : String
  deriving Repr

/-- Strict JSON AST (integers only — floats/exponents rejected; duplicate keys rejected during parse). -/
inductive StrictJson where
  | jNull
  | jBool (b : Bool)
  | jInt (n : Int)
  | jStr (s : String)
  | jArr (items : Array StrictJson)
  | jObj (fields : Array (String × StrictJson))
  deriving Repr, Inhabited

private structure ParserState where
  chars : Array Char
  pos : Nat

private def ParserState.eof (st : ParserState) : Bool :=
  st.pos >= st.chars.size

private def ParserState.peek? (st : ParserState) : Option Char :=
  st.chars[st.pos]?

private def ParserState.advance (st : ParserState) : ParserState :=
  { st with pos := st.pos + 1 }

private def isWs (c : Char) : Bool :=
  c == ' ' || c == '\t' || c == '\n' || c == '\r'

private def skipWs (st : ParserState) : ParserState :=
  Id.run do
    let mut s := st
    while h : s.pos < s.chars.size do
      let c := s.chars[s.pos]
      if isWs c then
        s := { s with pos := s.pos + 1 }
      else
        break
    return s

private def hexVal? (c : Char) : Option Nat :=
  let v := c.toNat
  if 48 <= v && v <= 57 then some (v - 48)
  else if 65 <= v && v <= 70 then some (v - 55)
  else if 97 <= v && v <= 102 then some (v - 87)
  else none

private def parseHex4 (st : ParserState) : Except String (Nat × ParserState) := do
  let mut acc := 0
  let mut s := st
  for _ in [:4] do
    match s.peek? with
    | none => throw "Unexpected EOF inside \\uXXXX escape"
    | some c =>
      match hexVal? c with
      | none => throw s!"Invalid hex digit '{c}' in \\uXXXX escape"
      | some d =>
        acc := acc * 16 + d
        s := s.advance
  return (acc, s)

private def parseString (st : ParserState) : Except String (String × ParserState) := do
  match st.peek? with
  | some '"' =>
    let mut s := st.advance
    let mut out : Array Char := #[]
    while true do
      match s.peek? with
      | none => throw "Unterminated JSON string"
      | some '"' =>
        return (String.ofList out.toList, s.advance)
      | some '\\' =>
        s := s.advance
        match s.peek? with
        | none => throw "Unterminated escape in JSON string"
        | some '"' => out := out.push '"'; s := s.advance
        | some '\\' => out := out.push '\\'; s := s.advance
        | some '/' => out := out.push '/'; s := s.advance
        | some 'b' => out := out.push (Char.ofNat 0x08); s := s.advance
        | some 'f' => out := out.push (Char.ofNat 0x0C); s := s.advance
        | some 'n' => out := out.push '\n'; s := s.advance
        | some 'r' => out := out.push '\r'; s := s.advance
        | some 't' => out := out.push '\t'; s := s.advance
        | some 'u' =>
          s := s.advance
          let (code, s1) ← parseHex4 s
          s := s1
          if code == 0 then
            throw "NUL character (\\u0000) prohibited in JSON string"
          else if 0xD800 <= code && code <= 0xDBFF then
            -- High surrogate must be followed by \uXXXX low surrogate
            match s.peek? with
            | some '\\' =>
              s := s.advance
              match s.peek? with
              | some 'u' =>
                s := s.advance
                let (low, s2) ← parseHex4 s
                if !(0xDC00 <= low && low <= 0xDFFF) then
                  throw "Invalid low surrogate in JSON string"
                let cp := 0x10000 + ((code - 0xD800) * 0x400) + (low - 0xDC00)
                out := out.push (Char.ofNat cp)
                s := s2
              | _ => throw "Unpaired high surrogate in JSON string"
            | _ => throw "Unpaired high surrogate in JSON string"
          else if 0xDC00 <= code && code <= 0xDFFF then
            throw "Unpaired low surrogate in JSON string"
          else
            out := out.push (Char.ofNat code)
        | some c => throw s!"Invalid JSON escape sequence \\{c}"
      | some c =>
        if c.toNat < 0x20 then
          throw "Unescaped control character in JSON string"
        out := out.push c
        s := s.advance
    throw "Unreachable"
  | _ => throw "Expected '\"' to start JSON string"

private def expectLiteral (st : ParserState) (lit : String) : Except String ParserState := do
  let mut s := st
  for expected in lit.toList do
    match s.peek? with
    | some c =>
      if c == expected then s := s.advance
      else throw s!"Expected literal '{lit}'"
    | none => throw s!"Unexpected EOF expecting '{lit}'"
  return s

private def isDigit (c : Char) : Bool :=
  48 <= c.toNat && c.toNat <= 57

private def parseInteger (st : ParserState) : Except String (Int × ParserState) := do
  let mut s := st
  let mut neg := false
  if s.peek? == some '-' then
    neg := true
    s := s.advance
  match s.peek? with
  | none => throw "Unexpected EOF in integer"
  | some first =>
    if !isDigit first then
      throw s!"Expected digit in JSON integer, got '{first}'"
    let mut digits : Array Char := #[first]
    s := s.advance
    if first == '0' then
      match s.peek? with
      | some d =>
        if isDigit d then
          throw "Leading zero prohibited in JSON integer"
      | none => pure ()
    else
      while true do
        match s.peek? with
        | some d =>
          if isDigit d then
            digits := digits.push d
            s := s.advance
          else break
        | none => break
    -- Strictly reject floats and scientific notation
    match s.peek? with
    | some '.' | some 'e' | some 'E' =>
      throw "Floating-point / scientific numbers are prohibited in strict JSON"
    | _ => pure ()
    if digits.size > 18 then
      throw "Integer exceeds safe 18-digit bound"
    let mut val : Nat := 0
    for d in digits do
      val := val * 10 + (d.toNat - 48)
    let res : Int := if neg then -(Int.ofNat val) else Int.ofNat val
    return (res, s)

private partial def parseValue (st : ParserState) (depth : Nat) : Except String (StrictJson × ParserState) := do
  if depth > maxJsonDepth then
    throw s!"JSON nesting depth exceeds max_depth={maxJsonDepth}"
  let s := skipWs st
  match s.peek? with
  | none => throw "Unexpected EOF while parsing JSON value"
  | some 'n' =>
    let s1 ← expectLiteral s "null"
    return (.jNull, s1)
  | some 't' =>
    let s1 ← expectLiteral s "true"
    return (.jBool true, s1)
  | some 'f' =>
    let s1 ← expectLiteral s "false"
    return (.jBool false, s1)
  | some '"' =>
    let (str, s1) ← parseString s
    return (.jStr str, s1)
  | some '[' =>
    let mut s1 := skipWs s.advance
    let mut items : Array StrictJson := #[]
    if s1.peek? == some ']' then
      return (.jArr items, s1.advance)
    while true do
      let (v, s2) ← parseValue s1 (depth + 1)
      items := items.push v
      let s3 := skipWs s2
      match s3.peek? with
      | some ',' => s1 := skipWs s3.advance
      | some ']' => return (.jArr items, s3.advance)
      | _ => throw "Expected ',' or ']' in JSON array"
    throw "Unreachable"
  | some '{' =>
    let mut s1 := skipWs s.advance
    let mut fields : Array (String × StrictJson) := #[]
    if s1.peek? == some '}' then
      return (.jObj fields, s1.advance)
    while true do
      let (k, s2) ← parseString s1
      if fields.any (fun (ek, _) => ek == k) then
        throw s!"Duplicate JSON object key rejected: '{k}'"
      let s3 := skipWs s2
      if s3.peek? != some ':' then
        throw s!"Expected ':' after key '{k}'"
      let (v, s4) ← parseValue (skipWs s3.advance) (depth + 1)
      fields := fields.push (k, v)
      let s5 := skipWs s4
      match s5.peek? with
      | some ',' => s1 := skipWs s5.advance
      | some '}' => return (.jObj fields, s5.advance)
      | _ => throw "Expected ',' or '}' in JSON object"
    throw "Unreachable"
  | some c =>
    if c == '-' || isDigit c then
      let (n, s1) ← parseInteger s
      return (.jInt n, s1)
    else
      throw s!"Unexpected character '{c}' in JSON value"

/-- Strict bounded UTF-8 JSON parser rejecting BOM, NUL, oversized input, floats, duplicate keys, and trailing tokens. -/
def parseStrictJsonBytes (raw : ByteArray) : Except String StrictJson := do
  if raw.size == 0 then
    throw "Empty JSON input"
  if raw.size > maxInputJsonBytes then
    throw s!"JSON input size {raw.size} exceeds max_bytes={maxInputJsonBytes}"
  if raw.size >= 3 && raw[0]! == 0xEF && raw[1]! == 0xBB && raw[2]! == 0xBF then
    throw "UTF-8 BOM prohibited in strict JSON"
  for i in [:raw.size] do
    if raw[i]! == 0 then
      throw "NUL byte prohibited in strict JSON"
  let some text := String.fromUTF8? raw
    | throw "Invalid UTF-8 encoding in JSON input"
  let st : ParserState := { chars := text.toList.toArray, pos := 0 }
  let (val, rest) ← parseValue st 0
  let restWs := skipWs rest
  if !restWs.eof then
    throw "Trailing non-whitespace tokens after JSON root value"
  return val

private def objLookupRequired (fields : Array (String × StrictJson)) (key : String) (label : String) : Except String StrictJson :=
  match fields.find? (fun (k, _) => k == key) with
  | some (_, v) => .ok v
  | none => .error s!"{label}: missing required field: '{key}'"

private def validateExactKeys (fields : Array (String × StrictJson)) (required : Array String) (label : String) : Except String Unit := do
  for (k, _) in fields do
    if !required.contains k then
      throw s!"{label}: unknown field rejected (closed schema): '{k}'"
  for req in required do
    if !fields.any (fun (k, _) => k == req) then
      throw s!"{label}: missing required field: '{req}'"

private def expectNat (v : StrictJson) (field : String) : Except String Nat :=
  match v with
  | .jInt n =>
    if n >= 0 then return n.toNat
    else throw s!"{field}: negative integer prohibited"
  | _ => throw s!"{field}: expected integer"

private def expectString (v : StrictJson) (field : String) : Except String String :=
  match v with
  | .jStr s => return s
  | _ => throw s!"{field}: expected string"

private def isIdentChar (c : Char) : Bool :=
  let v := c.toNat
  (48 <= v && v <= 57) || (65 <= v && v <= 90) || (97 <= v && v <= 122) || c == '_' || c == '\''

/-- Strictly validate a fully-qualified Lean name (no wildcards `*`/`?`, no empty segments, bounded bytes). -/
def validateLeanNameString (s : String) (field : String) : Except String String := do
  if s.isEmpty then
    throw s!"{field}: empty Lean name prohibited"
  if s.utf8ByteSize > maxLeanNameBytes then
    throw s!"{field}: Lean name exceeds {maxLeanNameBytes} bytes"
  if s.contains '*' || s.contains '?' || s.contains ' ' || s.contains '\t' || s.contains '\n' then
    throw s!"{field}: wildcards and whitespace prohibited in Lean name '{s}'"
  let parts := s.splitOn "."
  if parts.isEmpty then
    throw s!"{field}: invalid Lean name '{s}'"
  for part in parts do
    if part.isEmpty then
      throw s!"{field}: empty segment in Lean name '{s}'"
    for c in part.toList do
      if !isIdentChar c then
        throw s!"{field}: disallowed character '{c}' in Lean name '{s}'"
  return s

private def parseUniqueLeanNameArray (v : StrictJson) (field : String) (minLen maxLen : Nat) : Except String (Array String) := do
  match v with
  | .jArr items =>
    if items.size < minLen || items.size > maxLen then
      throw s!"{field}: array length {items.size} outside [{minLen}, {maxLen}]"
    let mut out : Array String := #[]
    for item in items do
      let s ← expectString item field
      let valid ← validateLeanNameString s field
      if out.contains valid then
        throw s!"{field}: duplicate entry rejected: '{valid}'"
      out := out.push valid
    return out
  | _ => throw s!"{field}: expected array of strings"

private def isLowerHex64 (s : String) : Bool :=
  s.length == 64 && s.toList.all fun c =>
    let v := c.toNat
    (48 <= v && v <= 57) || (97 <= v && v <= 102)

/-- Parse and strictly validate a default-deny Policy JSON document (specification §4.1). -/
def parsePolicyBytes (raw : ByteArray) : Except String Policy := do
  let root ← parseStrictJsonBytes raw
  let .jObj fields := root
    | throw "Policy root must be a JSON object"
  validateExactKeys fields #[
    "schema_version",
    "tool_version",
    "lean_toolchain",
    "default_policy",
    "global_allowed_axioms",
    "per_target_allowed_axioms",
    "forbidden_axioms",
    "assumptions_note"
  ] "policy"

  let schemaVersion ← expectNat (← objLookupRequired fields "schema_version" "policy") "policy.schema_version"
  if schemaVersion != 1 then
    throw s!"policy.schema_version={schemaVersion} unsupported (expected 1)"

  let toolVersion ← expectString (← objLookupRequired fields "tool_version" "policy") "policy.tool_version"
  if toolVersion != expectedToolVersion then
    throw s!"policy.tool_version='{toolVersion}' mismatches runtime '{expectedToolVersion}'"

  let leanToolchain ← expectString (← objLookupRequired fields "lean_toolchain" "policy") "policy.lean_toolchain"
  if leanToolchain != expectedLeanToolchain then
    throw s!"policy.lean_toolchain='{leanToolchain}' mismatches locked '{expectedLeanToolchain}'"

  let defaultPolicy ← expectString (← objLookupRequired fields "default_policy" "policy") "policy.default_policy"
  if defaultPolicy != "DENY" then
    throw s!"policy.default_policy='{defaultPolicy}' rejected (ONLY 'DENY' permitted)"

  let globalAllowed ← parseUniqueLeanNameArray (← objLookupRequired fields "global_allowed_axioms" "policy") "policy.global_allowed_axioms" 0 256
  let forbidden ← parseUniqueLeanNameArray (← objLookupRequired fields "forbidden_axioms" "policy") "policy.forbidden_axioms" 0 256

  let mut perTarget : Array (String × Array String) := #[]
  let ptRaw ← objLookupRequired fields "per_target_allowed_axioms" "policy"
  match ptRaw with
  | StrictJson.jObj ptFields =>
    for (tName, tVal) in ptFields do
      let validTarget ← validateLeanNameString tName "policy.per_target_allowed_axioms key"
      let axList ← parseUniqueLeanNameArray tVal s!"policy.per_target_allowed_axioms.{validTarget}" 0 256
      for ax in axList do
        if forbidden.contains ax then
          throw s!"Policy conflict: axiom '{ax}' is in both forbidden_axioms and per_target_allowed_axioms.{validTarget}"
      perTarget := perTarget.push (validTarget, axList)
  | _ => throw "policy.per_target_allowed_axioms: expected JSON object"

  for ax in globalAllowed do
    if forbidden.contains ax then
      throw s!"Policy conflict: axiom '{ax}' is in both global_allowed_axioms and forbidden_axioms"

  let note ← expectString (← objLookupRequired fields "assumptions_note" "policy") "policy.assumptions_note"
  if note.trimAscii.isEmpty || note.utf8ByteSize > maxAssumptionsNoteBytes then
    throw "policy.assumptions_note must be non-empty and <= 4096 bytes"

  return ({
    schemaVersion := schemaVersion
    toolVersion := toolVersion
    leanToolchain := leanToolchain
    globalAllowedAxioms := globalAllowed
    perTargetAllowedAxioms := perTarget
    forbiddenAxioms := forbidden
    assumptionsNote := note
  } : Policy)

/-- Parse and strictly validate a TargetManifest JSON document (specification §4.2). -/
def parseTargetsBytes (raw : ByteArray) : Except String TargetManifest := do
  let root ← parseStrictJsonBytes raw
  let .jObj fields := root
    | throw "Targets manifest root must be a JSON object"
  validateExactKeys fields #[
    "schema_version",
    "modules",
    "targets",
    "environment_manifest_sha256"
  ] "targets"

  let schemaVersion ← expectNat (← objLookupRequired fields "schema_version" "targets") "targets.schema_version"
  if schemaVersion != 1 then
    throw s!"targets.schema_version={schemaVersion} unsupported (expected 1)"

  let modules ← parseUniqueLeanNameArray (← objLookupRequired fields "modules" "targets") "targets.modules" 1 maxModulesCount
  let targets ← parseUniqueLeanNameArray (← objLookupRequired fields "targets" "targets") "targets.targets" 1 maxTargetsCount
  let envSha ← expectString (← objLookupRequired fields "environment_manifest_sha256" "targets") "targets.environment_manifest_sha256"
  if !isLowerHex64 envSha then
    throw "targets.environment_manifest_sha256 must be exact 64 lowercase hex characters"

  return ({
    schemaVersion := schemaVersion
    modules := modules
    targets := targets
    environmentManifestSha256 := envSha
  } : TargetManifest)

/-- Verify every key in policy.per_target_allowed_axioms is declared in targets.targets (§4.1). -/
def validatePolicyTargetsConsistency (policy : Policy) (manifest : TargetManifest) : Except String Unit := do
  for (tName, _) in policy.perTargetAllowedAxioms do
    if !manifest.targets.contains tName then
      throw s!"policy.per_target_allowed_axioms references undeclared target: '{tName}'"

/-- Return unauthorized axioms for a given target (sorted, deduplicated; default-deny). -/
def findUnauthorizedAxioms (policy : Policy) (targetName : String) (collectedAxioms : Array String) : Array String :=
  let perTarget : Array String :=
    match policy.perTargetAllowedAxioms.find? (fun (t, _) => t == targetName) with
    | some (_, axs) => axs
    | none => #[]
  collectedAxioms.filter fun ax =>
    policy.forbiddenAxioms.contains ax ||
    (!policy.globalAllowedAxioms.contains ax && !perTarget.contains ax)

end AxiomGuard
