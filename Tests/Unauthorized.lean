/- Synthetic negative fixtures: unauthorized custom axiom & intentional sorry (T09). -/
namespace Tests.Unauthorized

axiom syntheticForbiddenAxiom : False

theorem usesForbiddenAxiom : False := syntheticForbiddenAxiom

theorem usesIntentionalSorry : 1 = 2 := by sorry

end Tests.Unauthorized
