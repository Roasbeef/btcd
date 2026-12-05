import Mathlib.AlgebraicGeometry.EllipticCurve.Affine.Point
import Mathlib.Algebra.Field.ZMod
import Mathlib.GroupTheory.OrderOfElement

namespace K384
open WeierstrassCurve.Affine

/-- The short Weierstrass model with the same coefficients as secp256k1. -/
def model (p : ℕ) : WeierstrassCurve.Affine (ZMod p) := ⟨0, 0, 0, 0, 7⟩

variable {p : ℕ} [Fact p.Prime]
abbrev F (p : ℕ) := ZMod p

theorem equation {x y : F p} :
    (model p).Equation x y ↔ y ^ 2 = x ^ 3 + 7 := by
  simp [WeierstrassCurve.Affine.equation_iff, model]

/-- One x-coordinate and one sign bit suffice for every finite point. -/
private def encode : (model p).Point → Option (F p × Bool)
  | .zero => none
  | .some (x := x) (y := y) _ => some (x, decide (y.val ≤ (-y).val))

private theorem encode_injective : Function.Injective (encode (p := p)) := by
  rintro (_ | @⟨x,y,h⟩) (_ | @⟨x',y',h'⟩) he
  · rfl
  · cases he
  · cases he
  · change some (x, decide (y.val ≤ (-y).val)) = some (x', decide (y'.val ≤ (-y').val)) at he
    obtain ⟨rfl, hs⟩ := Prod.mk.inj (Option.some.inj he)
    have hsq := (equation.mp h.1).trans (equation.mp h'.1).symm
    rcases sq_eq_sq_iff_eq_or_eq_neg.mp hsq with hy | hy
    · subst y'; rfl
    · subst y
      simp only [neg_neg, decide_eq_decide] at hs
      have hval : (-y').val = y'.val := by omega
      have hy := ZMod.val_injective p hval
      congr 1

/-- Lagrange and the elementary two-points-per-x bound determine the full group order. -/
theorem card_eq_of_generator {n : ℕ} (G : (model p).Point)
    (hG : addOrderOf G = n) (hbound : 2 * p + 1 < 2 * n) :
    Nat.card (model p).Point = n := by
  letI : Finite (model p).Point := Finite.of_injective encode encode_injective
  have hpos : 0 < Nat.card (model p).Point := Nat.card_pos
  have hub := Nat.card_le_card_of_injective (encode (p := p)) encode_injective
  have hh : Nat.card (Option (F p × Bool)) = 2 * p + 1 := by
    simp [Nat.card_eq_fintype_card, F, ZMod.card, Nat.mul_comm]
  rw [hh] at hub
  obtain ⟨k, hk⟩ : n ∣ Nat.card (model p).Point := hG ▸ addOrderOf_dvd_natCard G
  have hn : 0 < n := by omega
  have hkpos : 0 < k := by by_contra! hh'; simp [show k = 0 by omega] at hk; omega
  have hklt : k < 2 := by
    by_contra! hh'
    have := Nat.mul_le_mul_left n hh'
    omega
  simpa [show k = 1 by omega] using hk

end K384
