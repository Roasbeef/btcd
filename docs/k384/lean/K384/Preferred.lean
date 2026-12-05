import Mathlib.Data.Int.ModEq
import Mathlib.Tactic.Linarith
import Mathlib.Tactic.LinearCombination
import Mathlib.Tactic.Ring

/-! Exact integer arithmetic for the preferred implementation candidate.
The split uses division and nearest-integer rounding. It specifies the result
a constant-time reciprocal implementation would need to reproduce or bound. -/
namespace K384.Preferred

def p : ℤ := 2^384 - 464289
def n : ℤ := 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFB9507B9C95E5C43BDCA695014908513BAC3F5F316D7B5103
def beta : ℤ := 0x114BC6C1AB890315FAB6E837FE1EC8A83F710D4D0A65DFB956F78F76E045481FC8FA88CE1D17ADA6C968B2E31433F4E7
def lam : ℤ := 0x1B6BE8E4D61F4A7AA9344B2FEB94C649A703326B78A7D6A79548A9BE408D99259C8AD2E47E3DB7E2018EEDFD8BB9FFC7

set_option exponentiation.threshold 512

theorem field_fold (lo hi : ℤ) : lo + 2^384 * hi ≡ lo + 464289 * hi [ZMOD p] := by
  apply Int.modEq_iff_dvd.mpr
  exact ⟨-hi, by unfold p; ring⟩

theorem cube_roots : beta^3 % p = 1 ∧ 1 < beta ∧ beta < p ∧
    lam^3 % n = 1 ∧ 1 < lam ∧ lam < n := by decide

def ax : ℤ := 4455985839122158548304480817625371162995140355045618113817
def ay : ℤ := -2722779631016413538474346945007139991056261296121139086270
def bx : ℤ := 2722779631016413538474346945007139991056261296121139086270
def byCoord : ℤ := 7178765470138572086778827762632511154051401651166757200087

theorem lattice_det : ax * byCoord - ay * bx = n := by decide
theorem lattice_kernel : (ax + lam * ay) % n = 0 ∧
    (bx + lam * byCoord) % n = 0 := by decide

private def nearest (x : ℤ) := (x + n / 2) / n
private def u (k : ℤ) := nearest (k * byCoord)
private def v (k : ℤ) := nearest (-k * ay)
def k₁ (k : ℤ) := k - u k * ax - v k * bx
def k₂ (k : ℤ) := -u k * ay - v k * byCoord

theorem reconstruct (k : ℤ) : k₁ k + lam * k₂ k ≡ k [ZMOD n] := by
  apply Int.modEq_iff_dvd.mpr
  refine ⟨u k * ((ax + lam * ay) / n) + v k * ((bx + lam * byCoord) / n), ?_⟩
  obtain ⟨a,b⟩ := lattice_kernel
  have ha := Int.emod_add_mul_ediv (ax + lam * ay) n
  have hb := Int.emod_add_mul_ediv (bx + lam * byCoord) n
  rw [a, zero_add] at ha
  rw [b, zero_add] at hb
  unfold k₁ k₂
  linear_combination -(u k) * ha - (v k) * hb

private theorem round_bounds (x : ℤ) :
    -(n / 2) ≤ x - nearest x * n ∧ x - nearest x * n ≤ n / 2 := by
  have h := Int.emod_add_mul_ediv (x + n / 2) n
  have h₀ := Int.emod_nonneg (x + n / 2) (by decide : n ≠ 0)
  have h₁ := Int.emod_lt_of_pos (x + n / 2) (by decide : 0 < n)
  unfold nearest
  rw [mul_comm n] at h
  have hodd : n = 2 * (n/2) + 1 := by decide
  omega

/-- For every integer scalar, both signed coefficients fit in 192 magnitude bits. -/
theorem split_bounds (k : ℤ) : |k₁ k| < 2^192 ∧ |k₂ k| < 2^192 := by
  obtain ⟨hulo, huhi⟩ := round_bounds (k * byCoord)
  obtain ⟨hvlo, hvhi⟩ := round_bounds (-k * ay)
  change _ ≤ _ - u k * n at hulo
  change _ - u k * n ≤ _ at huhi
  change _ ≤ _ - v k * n at hvlo
  change _ - v k * n ≤ _ at hvhi
  simp only [abs_lt, k₁, k₂]
  unfold n ax ay bx byCoord at *
  norm_num1 at *
  constructor <;> constructor <;> linarith only [hulo, huhi, hvlo, hvhi]

end K384.Preferred
