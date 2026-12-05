import K384.Parameters

/-! Verify an addition using a supplied slope. Checking a multiplication identity
avoids evaluating a large modular inverse inside the kernel. -/
namespace K384
namespace Certificate
open WeierstrassCurve.Affine

def point (x y : F p) (h : y ^ 2 = x ^ 3 + 7) : E.Point :=
  .some (E.equation_iff_nonsingular.mp (equation.mpr h))

private theorem same {x y u v : F p} {h : E.Nonsingular x y} {k : E.Nonsingular u v}
    (hx : x = u) (hy : y = v) : Point.some h = Point.some k := by
  subst u; subst v; rfl

private theorem fromSlope {x y u v X Y m : F p}
    {h₁ : y^2 = x^3+7} {h₂ : v^2 = u^3+7} {h₃ : Y^2 = X^3+7}
    (hn : ¬(x = u ∧ y = E.negY u v)) (hs : E.slope x u y v = m)
    (hx : E.addX x u m = X) (hy : E.addY x u y m = Y) :
    point x y h₁ + point u v h₂ = point X Y h₃ := by
  unfold point
  rw [Point.add_some hn]
  apply same
  · change E.addX x u (E.slope x u y v) = X
    rwa [hs]
  · change E.addY x u y (E.slope x u y v) = Y
    rwa [hs]

theorem double {x y X Y : F p} (m : F p)
    {h₁ : y^2 = x^3+7} {h₂ : Y^2 = X^3+7}
    (hn : y ≠ E.negY x y)
    (hm : 3*x^2 + 2*E.a₂*x + E.a₄ - E.a₁*y = m*(y-E.negY x y))
    (hx : E.addX x x m = X) (hy : E.addY x x y m = Y) :
    point x y h₁ + point x y h₁ = point X Y h₂ := by
  apply fromSlope (fun h => hn h.2) _ hx hy
  unfold slope
  rw [if_pos rfl, if_neg hn]
  exact (div_eq_iff (sub_ne_zero.mpr hn)).mpr hm

theorem secant {x y u v X Y : F p} (m : F p)
    {h₁ : y^2 = x^3+7} {h₂ : v^2 = u^3+7} {h₃ : Y^2 = X^3+7}
    (hn : x ≠ u) (hm : y-v = m*(x-u))
    (hx : E.addX x u m = X) (hy : E.addY x u y m = Y) :
    point x y h₁ + point u v h₂ = point X Y h₃ := by
  apply fromSlope (fun h => hn h.1) _ hx hy
  unfold slope
  rw [if_neg hn]
  exact (div_eq_iff (sub_ne_zero.mpr hn)).mpr hm

theorem vertical {x y u v : F p} {h₁ : y^2 = x^3+7} {h₂ : v^2 = u^3+7}
    (hx : x = u) (hy : y = E.negY u v) : point x y h₁ + point u v h₂ = 0 :=
  Point.add_of_Y_eq hx hy

theorem twice (k : ℕ) : (2*k) • G = k • G + k • G := by
  rw [two_mul, add_nsmul]

end Certificate
end K384
