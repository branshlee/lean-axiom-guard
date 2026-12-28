/- Minimal synthetic verification demo (T09 scaffold). -/
theorem demoSum : 2 + 2 = 4 := rfl

def main : IO Unit :=
  IO.println "lean-axiom-guard synthetic verification demo (T09 scaffold)"
