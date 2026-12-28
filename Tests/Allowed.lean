/- Synthetic positive arithmetic and propositional fixtures for lean-axiom-guard (T09). -/
namespace Tests.Allowed

theorem addZeroRight (n : Nat) : n + 0 = n := rfl

theorem propextExample (p q : Prop) (h : p ↔ q) : p = q := propext h

end Tests.Allowed
