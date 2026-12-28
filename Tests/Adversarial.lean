/- Synthetic adversarial fixture: `native_decide` compiler trust escape on Lean 4.30.0 (T09). -/
namespace Tests.Adversarial

theorem usesNativeDecide : (10 + 20 == 30) = true := by native_decide

end Tests.Adversarial
