import K384.Group
import K384.Primes

/-! A 384-bit prime-order curve with Bitcoin's short Weierstrass coefficients. -/
namespace K384
set_option exponentiation.threshold 512

def p : ℕ := 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF94A177
def n : ℕ := 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF1232A9EB53D369B8824641EC31FA9028AB47EA7B46F762DD

theorem field_modulus : p = 2^384 - 2^192 - 7036553 := by decide
theorem widths : 2^383 ≤ p ∧ p < n ∧ n < 2^384 := by decide

instance : Fact p.Prime := ⟨p_prime⟩
instance : Fact n.Prime := ⟨n_prime⟩

abbrev E := model p

theorem discriminant : E.Δ = -21168 := by decide
instance : E.IsElliptic := ⟨isUnit_iff_ne_zero.mpr (by rw [discriminant]; decide)⟩

def gx : F p := 1
def gy : F p := 0x5054EC3878C6B077F6812FE062C7497DA471E352F1C0956B68CCC1A984B9386092D2367B42DD3C5EF8317349DD94DDF5

theorem generator_on_curve : gy^2 = gx^3 + 7 := by decide

def G : E.Point := .some (E.equation_iff_nonsingular.mp (equation.mpr generator_on_curve))

theorem generator_ne_zero : G ≠ 0 := WeierstrassCurve.Affine.Point.some_ne_zero _

end K384
