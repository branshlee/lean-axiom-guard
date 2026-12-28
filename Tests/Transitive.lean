/- Synthetic transitive dependency fixture (T09). -/
import Tests.Unauthorized

namespace Tests.Transitive

theorem dependsTransitivelyOnForbidden : True := by
  have _ := Tests.Unauthorized.usesForbiddenAxiom
  trivial

end Tests.Transitive
