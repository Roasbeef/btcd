import K384.Multiple
import K384.Preferred

/-! The generator spans the entire group of rational points. -/
namespace K384

theorem generator_order : addOrderOf G = n :=
  addOrderOf_eq_prime generator_mul generator_ne_zero

theorem group_order : Nat.card E.Point = n :=
  card_eq_of_generator G generator_order (by decide)

theorem cofactor_one : Nat.card E.Point / addOrderOf G = 1 := by
  rw [group_order, generator_order]
  decide

end K384
