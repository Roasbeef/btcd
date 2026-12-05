import Mathlib.NumberTheory.LucasPrimality
import Mathlib.Tactic.ReduceModChar
import Mathlib.Tactic.NormNum.Prime

/-! Lucas–Pratt certificates for the two domain primes. The witness has full
multiplicative order modulo the candidate. Each `step` consumes one prime
power in the complete factorization of its predecessor. -/
namespace K384
private inductive Factors (m a : ℕ) : ℕ → Prop where
  | one : Factors m a 1
  | step (q k r : ℕ) : q.Prime → (a : ZMod m) ^ ((m - 1) / q) ≠ 1 →
      Factors m a r → Factors m a (q ^ k * r)

private theorem Factors.test {m a s : ℕ} (h : Factors m a s)
    {d : ℕ} (hd : d.Prime) (hs : d ∣ s) :
    (a : ZMod m) ^ ((m - 1) / d) ≠ 1 := by
  induction h with
  | one => exact False.elim (hd.not_dvd_one hs)
  | step q k r hq htest _ ih =>
    rcases hd.dvd_mul.mp hs with h | h
    · have := hd.dvd_of_dvd_pow h
      rwa [(Nat.prime_dvd_prime_iff_eq hd hq).mp this]
    · exact ih h

private theorem certify (m a : ℕ) (h : (a : ZMod m) ^ (m - 1) = 1)
    (f : Factors m a (m-1)) : Nat.Prime m :=
  lucas_primality m a h (fun _ hd hs => f.test hd hs)

private theorem prime_2 : Nat.Prime 2 := by norm_num

private theorem prime_3 : Nat.Prime 3 := by norm_num

private theorem prime_7 : Nat.Prime 7 := by norm_num

private theorem prime_23 : Nat.Prime 23 := by norm_num

private theorem prime_5 : Nat.Prime 5 := by norm_num

private theorem prime_113 : Nat.Prime 113 := by
  apply certify 113 3
  · change (3 : ZMod 113) ^ 112 = 1
    reduce_mod_char
  · refine .step 2 4 7 prime_2 ?_ ?_
    · change (3 : ZMod 113) ^ 56 ≠ 1
      reduce_mod_char; decide
    refine .step 7 1 1 prime_7 ?_ ?_
    · change (3 : ZMod 113) ^ 16 ≠ 1
      reduce_mod_char; decide
    exact .one

private theorem prime_631 : Nat.Prime 631 := by
  apply certify 631 3
  · change (3 : ZMod 631) ^ 630 = 1
    reduce_mod_char
  · refine .step 2 1 315 prime_2 ?_ ?_
    · change (3 : ZMod 631) ^ 315 ≠ 1
      reduce_mod_char; decide
    refine .step 3 2 35 prime_3 ?_ ?_
    · change (3 : ZMod 631) ^ 210 ≠ 1
      reduce_mod_char; decide
    refine .step 5 1 7 prime_5 ?_ ?_
    · change (3 : ZMod 631) ^ 126 ≠ 1
      reduce_mod_char; decide
    refine .step 7 1 1 prime_7 ?_ ?_
    · change (3 : ZMod 631) ^ 90 ≠ 1
      reduce_mod_char; decide
    exact .one

private theorem prime_5704241 : Nat.Prime 5704241 := by
  apply certify 5704241 15
  · change (15 : ZMod 5704241) ^ 5704240 = 1
    reduce_mod_char
  · refine .step 2 4 356515 prime_2 ?_ ?_
    · change (15 : ZMod 5704241) ^ 2852120 ≠ 1
      reduce_mod_char; decide
    refine .step 5 1 71303 prime_5 ?_ ?_
    · change (15 : ZMod 5704241) ^ 1140848 ≠ 1
      reduce_mod_char; decide
    refine .step 113 1 631 prime_113 ?_ ?_
    · change (15 : ZMod 5704241) ^ 50480 ≠ 1
      reduce_mod_char; decide
    refine .step 631 1 1 prime_631 ?_ ?_
    · change (15 : ZMod 5704241) ^ 9040 ≠ 1
      reduce_mod_char; decide
    exact .one

private theorem prime_757 : Nat.Prime 757 := by
  apply certify 757 2
  · change (2 : ZMod 757) ^ 756 = 1
    reduce_mod_char
  · refine .step 2 2 189 prime_2 ?_ ?_
    · change (2 : ZMod 757) ^ 378 ≠ 1
      reduce_mod_char; decide
    refine .step 3 3 7 prime_3 ?_ ?_
    · change (2 : ZMod 757) ^ 252 ≠ 1
      reduce_mod_char; decide
    refine .step 7 1 1 prime_7 ?_ ?_
    · change (2 : ZMod 757) ^ 108 ≠ 1
      reduce_mod_char; decide
    exact .one

private theorem prime_47 : Nat.Prime 47 := by norm_num

private theorem prime_61 : Nat.Prime 61 := by norm_num

private theorem prime_51607 : Nat.Prime 51607 := by
  apply certify 51607 3
  · change (3 : ZMod 51607) ^ 51606 = 1
    reduce_mod_char
  · refine .step 2 1 25803 prime_2 ?_ ?_
    · change (3 : ZMod 51607) ^ 25803 ≠ 1
      reduce_mod_char; decide
    refine .step 3 2 2867 prime_3 ?_ ?_
    · change (3 : ZMod 51607) ^ 17202 ≠ 1
      reduce_mod_char; decide
    refine .step 47 1 61 prime_47 ?_ ?_
    · change (3 : ZMod 51607) ^ 1098 ≠ 1
      reduce_mod_char; decide
    refine .step 61 1 1 prime_61 ?_ ?_
    · change (3 : ZMod 51607) ^ 846 ≠ 1
      reduce_mod_char; decide
    exact .one

private theorem prime_6563171833 : Nat.Prime 6563171833 := by
  apply certify 6563171833 10
  · change (10 : ZMod 6563171833) ^ 6563171832 = 1
    reduce_mod_char
  · refine .step 2 3 820396479 prime_2 ?_ ?_
    · change (10 : ZMod 6563171833) ^ 3281585916 ≠ 1
      reduce_mod_char; decide
    refine .step 3 1 273465493 prime_3 ?_ ?_
    · change (10 : ZMod 6563171833) ^ 2187723944 ≠ 1
      reduce_mod_char; decide
    refine .step 7 1 39066499 prime_7 ?_ ?_
    · change (10 : ZMod 6563171833) ^ 937595976 ≠ 1
      reduce_mod_char; decide
    refine .step 757 1 51607 prime_757 ?_ ?_
    · change (10 : ZMod 6563171833) ^ 8669976 ≠ 1
      reduce_mod_char; decide
    refine .step 51607 1 1 prime_51607 ?_ ?_
    · change (10 : ZMod 6563171833) ^ 127176 ≠ 1
      reduce_mod_char; decide
    exact .one

private theorem prime_13 : Nat.Prime 13 := by norm_num

private theorem prime_313 : Nat.Prime 313 := by
  apply certify 313 10
  · change (10 : ZMod 313) ^ 312 = 1
    reduce_mod_char
  · refine .step 2 3 39 prime_2 ?_ ?_
    · change (10 : ZMod 313) ^ 156 ≠ 1
      reduce_mod_char; decide
    refine .step 3 1 13 prime_3 ?_ ?_
    · change (10 : ZMod 313) ^ 104 ≠ 1
      reduce_mod_char; decide
    refine .step 13 1 1 prime_13 ?_ ?_
    · change (10 : ZMod 313) ^ 24 ≠ 1
      reduce_mod_char; decide
    exact .one

private theorem prime_127 : Nat.Prime 127 := by
  apply certify 127 3
  · change (3 : ZMod 127) ^ 126 = 1
    reduce_mod_char
  · refine .step 2 1 63 prime_2 ?_ ?_
    · change (3 : ZMod 127) ^ 63 ≠ 1
      reduce_mod_char; decide
    refine .step 3 2 7 prime_3 ?_ ?_
    · change (3 : ZMod 127) ^ 42 ≠ 1
      reduce_mod_char; decide
    refine .step 7 1 1 prime_7 ?_ ?_
    · change (3 : ZMod 127) ^ 18 ≠ 1
      reduce_mod_char; decide
    exact .one

private theorem prime_7621 : Nat.Prime 7621 := by
  apply certify 7621 2
  · change (2 : ZMod 7621) ^ 7620 = 1
    reduce_mod_char
  · refine .step 2 2 1905 prime_2 ?_ ?_
    · change (2 : ZMod 7621) ^ 3810 ≠ 1
      reduce_mod_char; decide
    refine .step 3 1 635 prime_3 ?_ ?_
    · change (2 : ZMod 7621) ^ 2540 ≠ 1
      reduce_mod_char; decide
    refine .step 5 1 127 prime_5 ?_ ?_
    · change (2 : ZMod 7621) ^ 1524 ≠ 1
      reduce_mod_char; decide
    refine .step 127 1 1 prime_127 ?_ ?_
    · change (2 : ZMod 7621) ^ 60 ≠ 1
      reduce_mod_char; decide
    exact .one

private theorem prime_17 : Nat.Prime 17 := by norm_num

private theorem prime_487 : Nat.Prime 487 := by
  apply certify 487 3
  · change (3 : ZMod 487) ^ 486 = 1
    reduce_mod_char
  · refine .step 2 1 243 prime_2 ?_ ?_
    · change (3 : ZMod 487) ^ 243 ≠ 1
      reduce_mod_char; decide
    refine .step 3 5 1 prime_3 ?_ ?_
    · change (3 : ZMod 487) ^ 162 ≠ 1
      reduce_mod_char; decide
    exact .one

private theorem prime_1949 : Nat.Prime 1949 := by
  apply certify 1949 2
  · change (2 : ZMod 1949) ^ 1948 = 1
    reduce_mod_char
  · refine .step 2 2 487 prime_2 ?_ ?_
    · change (2 : ZMod 1949) ^ 974 ≠ 1
      reduce_mod_char; decide
    refine .step 487 1 1 prime_487 ?_ ?_
    · change (2 : ZMod 1949) ^ 4 ≠ 1
      reduce_mod_char; decide
    exact .one

private theorem prime_11 : Nat.Prime 11 := by norm_num

private theorem prime_353 : Nat.Prime 353 := by
  apply certify 353 3
  · change (3 : ZMod 353) ^ 352 = 1
    reduce_mod_char
  · refine .step 2 5 11 prime_2 ?_ ?_
    · change (3 : ZMod 353) ^ 176 ≠ 1
      reduce_mod_char; decide
    refine .step 11 1 1 prime_11 ?_ ?_
    · change (3 : ZMod 353) ^ 32 ≠ 1
      reduce_mod_char; decide
    exact .one

private theorem prime_2251 : Nat.Prime 2251 := by
  apply certify 2251 7
  · change (7 : ZMod 2251) ^ 2250 = 1
    reduce_mod_char
  · refine .step 2 1 1125 prime_2 ?_ ?_
    · change (7 : ZMod 2251) ^ 1125 ≠ 1
      reduce_mod_char; decide
    refine .step 3 2 125 prime_3 ?_ ?_
    · change (7 : ZMod 2251) ^ 750 ≠ 1
      reduce_mod_char; decide
    refine .step 5 3 1 prime_5 ?_ ?_
    · change (7 : ZMod 2251) ^ 450 ≠ 1
      reduce_mod_char; decide
    exact .one

private theorem prime_1589207 : Nat.Prime 1589207 := by
  apply certify 1589207 5
  · change (5 : ZMod 1589207) ^ 1589206 = 1
    reduce_mod_char
  · refine .step 2 1 794603 prime_2 ?_ ?_
    · change (5 : ZMod 1589207) ^ 794603 ≠ 1
      reduce_mod_char; decide
    refine .step 353 1 2251 prime_353 ?_ ?_
    · change (5 : ZMod 1589207) ^ 4502 ≠ 1
      reduce_mod_char; decide
    refine .step 2251 1 1 prime_2251 ?_ ?_
    · change (5 : ZMod 1589207) ^ 706 ≠ 1
      reduce_mod_char; decide
    exact .one

private theorem prime_171634357 : Nat.Prime 171634357 := by
  apply certify 171634357 2
  · change (2 : ZMod 171634357) ^ 171634356 = 1
    reduce_mod_char
  · refine .step 2 2 42908589 prime_2 ?_ ?_
    · change (2 : ZMod 171634357) ^ 85817178 ≠ 1
      reduce_mod_char; decide
    refine .step 3 3 1589207 prime_3 ?_ ?_
    · change (2 : ZMod 171634357) ^ 57211452 ≠ 1
      reduce_mod_char; decide
    refine .step 1589207 1 1 prime_1589207 ?_ ?_
    · change (2 : ZMod 171634357) ^ 108 ≠ 1
      reduce_mod_char; decide
    exact .one

private theorem prime_34120566902887 : Nat.Prime 34120566902887 := by
  apply certify 34120566902887 5
  · change (5 : ZMod 34120566902887) ^ 34120566902886 = 1
    reduce_mod_char
  · refine .step 2 1 17060283451443 prime_2 ?_ ?_
    · change (5 : ZMod 34120566902887) ^ 17060283451443 ≠ 1
      reduce_mod_char; decide
    refine .step 3 1 5686761150481 prime_3 ?_ ?_
    · change (5 : ZMod 34120566902887) ^ 11373522300962 ≠ 1
      reduce_mod_char; decide
    refine .step 17 1 334515361793 prime_17 ?_ ?_
    · change (5 : ZMod 34120566902887) ^ 2007092170758 ≠ 1
      reduce_mod_char; decide
    refine .step 1949 1 171634357 prime_1949 ?_ ?_
    · change (5 : ZMod 34120566902887) ^ 17506704414 ≠ 1
      reduce_mod_char; decide
    refine .step 171634357 1 1 prime_171634357 ?_ ?_
    · change (5 : ZMod 34120566902887) ^ 198798 ≠ 1
      reduce_mod_char; decide
    exact .one

private theorem prime_813902790348402718511 : Nat.Prime 813902790348402718511 := by
  apply certify 813902790348402718511 11
  · change (11 : ZMod 813902790348402718511) ^ 813902790348402718510 = 1
    reduce_mod_char
  · refine .step 2 1 406951395174201359255 prime_2 ?_ ?_
    · change (11 : ZMod 813902790348402718511) ^ 406951395174201359255 ≠ 1
      reduce_mod_char; decide
    refine .step 5 1 81390279034840271851 prime_5 ?_ ?_
    · change (11 : ZMod 813902790348402718511) ^ 162780558069680543702 ≠ 1
      reduce_mod_char; decide
    refine .step 313 1 260032840366901827 prime_313 ?_ ?_
    · change (11 : ZMod 813902790348402718511) ^ 2600328403669018270 ≠ 1
      reduce_mod_char; decide
    refine .step 7621 1 34120566902887 prime_7621 ?_ ?_
    · change (11 : ZMod 813902790348402718511) ^ 106797374406036310 ≠ 1
      reduce_mod_char; decide
    refine .step 34120566902887 1 1 prime_34120566902887 ?_ ?_
    · change (11 : ZMod 813902790348402718511) ^ 23853730 ≠ 1
      reduce_mod_char; decide
    exact .one

private theorem prime_101 : Nat.Prime 101 := by
  apply certify 101 2
  · change (2 : ZMod 101) ^ 100 = 1
    reduce_mod_char
  · refine .step 2 2 25 prime_2 ?_ ?_
    · change (2 : ZMod 101) ^ 50 ≠ 1
      reduce_mod_char; decide
    refine .step 5 2 1 prime_5 ?_ ?_
    · change (2 : ZMod 101) ^ 20 ≠ 1
      reduce_mod_char; decide
    exact .one

private theorem prime_53 : Nat.Prime 53 := by norm_num

private theorem prime_3181 : Nat.Prime 3181 := by
  apply certify 3181 7
  · change (7 : ZMod 3181) ^ 3180 = 1
    reduce_mod_char
  · refine .step 2 2 795 prime_2 ?_ ?_
    · change (7 : ZMod 3181) ^ 1590 ≠ 1
      reduce_mod_char; decide
    refine .step 3 1 265 prime_3 ?_ ?_
    · change (7 : ZMod 3181) ^ 1060 ≠ 1
      reduce_mod_char; decide
    refine .step 5 1 53 prime_5 ?_ ?_
    · change (7 : ZMod 3181) ^ 636 ≠ 1
      reduce_mod_char; decide
    refine .step 53 1 1 prime_53 ?_ ?_
    · change (7 : ZMod 3181) ^ 60 ≠ 1
      reduce_mod_char; decide
    exact .one

private theorem prime_6101 : Nat.Prime 6101 := by
  apply certify 6101 2
  · change (2 : ZMod 6101) ^ 6100 = 1
    reduce_mod_char
  · refine .step 2 2 1525 prime_2 ?_ ?_
    · change (2 : ZMod 6101) ^ 3050 ≠ 1
      reduce_mod_char; decide
    refine .step 5 2 61 prime_5 ?_ ?_
    · change (2 : ZMod 6101) ^ 1220 ≠ 1
      reduce_mod_char; decide
    refine .step 61 1 1 prime_61 ?_ ?_
    · change (2 : ZMod 6101) ^ 100 ≠ 1
      reduce_mod_char; decide
    exact .one

private theorem prime_431229783821 : Nat.Prime 431229783821 := by
  apply certify 431229783821 2
  · change (2 : ZMod 431229783821) ^ 431229783820 = 1
    reduce_mod_char
  · refine .step 2 2 107807445955 prime_2 ?_ ?_
    · change (2 : ZMod 431229783821) ^ 215614891910 ≠ 1
      reduce_mod_char; decide
    refine .step 5 1 21561489191 prime_5 ?_ ?_
    · change (2 : ZMod 431229783821) ^ 86245956764 ≠ 1
      reduce_mod_char; decide
    refine .step 11 1 1960135381 prime_11 ?_ ?_
    · change (2 : ZMod 431229783821) ^ 39202707620 ≠ 1
      reduce_mod_char; decide
    refine .step 101 1 19407281 prime_101 ?_ ?_
    · change (2 : ZMod 431229783821) ^ 4269601820 ≠ 1
      reduce_mod_char; decide
    refine .step 3181 1 6101 prime_3181 ?_ ?_
    · change (2 : ZMod 431229783821) ^ 135564220 ≠ 1
      reduce_mod_char; decide
    refine .step 6101 1 1 prime_6101 ?_ ?_
    · change (2 : ZMod 431229783821) ^ 70681820 ≠ 1
      reduce_mod_char; decide
    exact .one

private theorem prime_29 : Nat.Prime 29 := by norm_num

private theorem prime_19 : Nat.Prime 19 := by norm_num

private theorem prime_191 : Nat.Prime 191 := by
  apply certify 191 19
  · change (19 : ZMod 191) ^ 190 = 1
    reduce_mod_char
  · refine .step 2 1 95 prime_2 ?_ ?_
    · change (19 : ZMod 191) ^ 95 ≠ 1
      reduce_mod_char; decide
    refine .step 5 1 19 prime_5 ?_ ?_
    · change (19 : ZMod 191) ^ 38 ≠ 1
      reduce_mod_char; decide
    refine .step 19 1 1 prime_19 ?_ ?_
    · change (19 : ZMod 191) ^ 10 ≠ 1
      reduce_mod_char; decide
    exact .one

private theorem prime_31 : Nat.Prime 31 := by norm_num

private theorem prime_59 : Nat.Prime 59 := by norm_num

private theorem prime_3659 : Nat.Prime 3659 := by
  apply certify 3659 2
  · change (2 : ZMod 3659) ^ 3658 = 1
    reduce_mod_char
  · refine .step 2 1 1829 prime_2 ?_ ?_
    · change (2 : ZMod 3659) ^ 1829 ≠ 1
      reduce_mod_char; decide
    refine .step 31 1 59 prime_31 ?_ ?_
    · change (2 : ZMod 3659) ^ 118 ≠ 1
      reduce_mod_char; decide
    refine .step 59 1 1 prime_59 ?_ ?_
    · change (2 : ZMod 3659) ^ 62 ≠ 1
      reduce_mod_char; decide
    exact .one

private theorem prime_248813 : Nat.Prime 248813 := by
  apply certify 248813 2
  · change (2 : ZMod 248813) ^ 248812 = 1
    reduce_mod_char
  · refine .step 2 2 62203 prime_2 ?_ ?_
    · change (2 : ZMod 248813) ^ 124406 ≠ 1
      reduce_mod_char; decide
    refine .step 17 1 3659 prime_17 ?_ ?_
    · change (2 : ZMod 248813) ^ 14636 ≠ 1
      reduce_mod_char; decide
    refine .step 3659 1 1 prime_3659 ?_ ?_
    · change (2 : ZMod 248813) ^ 68 ≠ 1
      reduce_mod_char; decide
    exact .one

private theorem prime_197 : Nat.Prime 197 := by
  apply certify 197 2
  · change (2 : ZMod 197) ^ 196 = 1
    reduce_mod_char
  · refine .step 2 2 49 prime_2 ?_ ?_
    · change (2 : ZMod 197) ^ 98 ≠ 1
      reduce_mod_char; decide
    refine .step 7 2 1 prime_7 ?_ ?_
    · change (2 : ZMod 197) ^ 28 ≠ 1
      reduce_mod_char; decide
    exact .one

private theorem prime_697381 : Nat.Prime 697381 := by
  apply certify 697381 6
  · change (6 : ZMod 697381) ^ 697380 = 1
    reduce_mod_char
  · refine .step 2 2 174345 prime_2 ?_ ?_
    · change (6 : ZMod 697381) ^ 348690 ≠ 1
      reduce_mod_char; decide
    refine .step 3 1 58115 prime_3 ?_ ?_
    · change (6 : ZMod 697381) ^ 232460 ≠ 1
      reduce_mod_char; decide
    refine .step 5 1 11623 prime_5 ?_ ?_
    · change (6 : ZMod 697381) ^ 139476 ≠ 1
      reduce_mod_char; decide
    refine .step 59 1 197 prime_59 ?_ ?_
    · change (6 : ZMod 697381) ^ 11820 ≠ 1
      reduce_mod_char; decide
    refine .step 197 1 1 prime_197 ?_ ?_
    · change (6 : ZMod 697381) ^ 3540 ≠ 1
      reduce_mod_char; decide
    exact .one

private theorem prime_34600075345183213 : Nat.Prime 34600075345183213 := by
  apply certify 34600075345183213 5
  · change (5 : ZMod 34600075345183213) ^ 34600075345183212 = 1
    reduce_mod_char
  · refine .step 2 2 8650018836295803 prime_2 ?_ ?_
    · change (5 : ZMod 34600075345183213) ^ 17300037672591606 ≠ 1
      reduce_mod_char; decide
    refine .step 3 2 961113204032867 prime_3 ?_ ?_
    · change (5 : ZMod 34600075345183213) ^ 11533358448394404 ≠ 1
      reduce_mod_char; decide
    refine .step 29 1 33141834621823 prime_29 ?_ ?_
    · change (5 : ZMod 34600075345183213) ^ 1193106046385628 ≠ 1
      reduce_mod_char; decide
    refine .step 191 1 173517458753 prime_191 ?_ ?_
    · change (5 : ZMod 34600075345183213) ^ 181152226938132 ≠ 1
      reduce_mod_char; decide
    refine .step 248813 1 697381 prime_248813 ?_ ?_
    · change (5 : ZMod 34600075345183213) ^ 139060560924 ≠ 1
      reduce_mod_char; decide
    refine .step 697381 1 1 prime_697381 ?_ ?_
    · change (5 : ZMod 34600075345183213) ^ 49614307452 ≠ 1
      reduce_mod_char; decide
    exact .one

private theorem prime_6027915536562642233833791536693 : Nat.Prime 6027915536562642233833791536693 := by
  apply certify 6027915536562642233833791536693 2
  · change (2 : ZMod 6027915536562642233833791536693) ^ 6027915536562642233833791536692 = 1
    reduce_mod_char
  · refine .step 2 2 1506978884140660558458447884173 prime_2 ?_ ?_
    · change (2 : ZMod 6027915536562642233833791536693) ^ 3013957768281321116916895768346 ≠ 1
      reduce_mod_char; decide
    refine .step 101 1 14920583011293668895628196873 prime_101 ?_ ?_
    · change (2 : ZMod 6027915536562642233833791536693) ^ 59682332045174675582512787492 ≠ 1
      reduce_mod_char; decide
    refine .step 431229783821 1 34600075345183213 prime_431229783821 ?_ ?_
    · change (2 : ZMod 6027915536562642233833791536693) ^ 13978430439454018052 ≠ 1
      reduce_mod_char; decide
    refine .step 34600075345183213 1 1 prime_34600075345183213 ?_ ?_
    · change (2 : ZMod 6027915536562642233833791536693) ^ 174216832663684 ≠ 1
      reduce_mod_char; decide
    exact .one

private theorem prime_73 : Nat.Prime 73 := by norm_num

private theorem prime_1901 : Nat.Prime 1901 := by
  apply certify 1901 2
  · change (2 : ZMod 1901) ^ 1900 = 1
    reduce_mod_char
  · refine .step 2 2 475 prime_2 ?_ ?_
    · change (2 : ZMod 1901) ^ 950 ≠ 1
      reduce_mod_char; decide
    refine .step 5 2 19 prime_5 ?_ ?_
    · change (2 : ZMod 1901) ^ 380 ≠ 1
      reduce_mod_char; decide
    refine .step 19 1 1 prime_19 ?_ ?_
    · change (2 : ZMod 1901) ^ 100 ≠ 1
      reduce_mod_char; decide
    exact .one

private theorem prime_8896681 : Nat.Prime 8896681 := by
  apply certify 8896681 7
  · change (7 : ZMod 8896681) ^ 8896680 = 1
    reduce_mod_char
  · refine .step 2 3 1112085 prime_2 ?_ ?_
    · change (7 : ZMod 8896681) ^ 4448340 ≠ 1
      reduce_mod_char; decide
    refine .step 3 2 123565 prime_3 ?_ ?_
    · change (7 : ZMod 8896681) ^ 2965560 ≠ 1
      reduce_mod_char; decide
    refine .step 5 1 24713 prime_5 ?_ ?_
    · change (7 : ZMod 8896681) ^ 1779336 ≠ 1
      reduce_mod_char; decide
    refine .step 13 1 1901 prime_13 ?_ ?_
    · change (7 : ZMod 8896681) ^ 684360 ≠ 1
      reduce_mod_char; decide
    refine .step 1901 1 1 prime_1901 ?_ ?_
    · change (7 : ZMod 8896681) ^ 4680 ≠ 1
      reduce_mod_char; decide
    exact .one

private theorem prime_181 : Nat.Prime 181 := by
  apply certify 181 2
  · change (2 : ZMod 181) ^ 180 = 1
    reduce_mod_char
  · refine .step 2 2 45 prime_2 ?_ ?_
    · change (2 : ZMod 181) ^ 90 ≠ 1
      reduce_mod_char; decide
    refine .step 3 2 5 prime_3 ?_ ?_
    · change (2 : ZMod 181) ^ 60 ≠ 1
      reduce_mod_char; decide
    refine .step 5 1 1 prime_5 ?_ ?_
    · change (2 : ZMod 181) ^ 36 ≠ 1
      reduce_mod_char; decide
    exact .one

private theorem prime_12671 : Nat.Prime 12671 := by
  apply certify 12671 14
  · change (14 : ZMod 12671) ^ 12670 = 1
    reduce_mod_char
  · refine .step 2 1 6335 prime_2 ?_ ?_
    · change (14 : ZMod 12671) ^ 6335 ≠ 1
      reduce_mod_char; decide
    refine .step 5 1 1267 prime_5 ?_ ?_
    · change (14 : ZMod 12671) ^ 2534 ≠ 1
      reduce_mod_char; decide
    refine .step 7 1 181 prime_7 ?_ ?_
    · change (14 : ZMod 12671) ^ 1810 ≠ 1
      reduce_mod_char; decide
    refine .step 181 1 1 prime_181 ?_ ?_
    · change (14 : ZMod 12671) ^ 70 ≠ 1
      reduce_mod_char; decide
    exact .one

private theorem prime_25343 : Nat.Prime 25343 := by
  apply certify 25343 5
  · change (5 : ZMod 25343) ^ 25342 = 1
    reduce_mod_char
  · refine .step 2 1 12671 prime_2 ?_ ?_
    · change (5 : ZMod 25343) ^ 12671 ≠ 1
      reduce_mod_char; decide
    refine .step 12671 1 1 prime_12671 ?_ ?_
    · change (5 : ZMod 25343) ^ 2 ≠ 1
      reduce_mod_char; decide
    exact .one

private theorem prime_1459 : Nat.Prime 1459 := by
  apply certify 1459 3
  · change (3 : ZMod 1459) ^ 1458 = 1
    reduce_mod_char
  · refine .step 2 1 729 prime_2 ?_ ?_
    · change (3 : ZMod 1459) ^ 729 ≠ 1
      reduce_mod_char; decide
    refine .step 3 6 1 prime_3 ?_ ?_
    · change (3 : ZMod 1459) ^ 486 ≠ 1
      reduce_mod_char; decide
    exact .one

private theorem prime_87541 : Nat.Prime 87541 := by
  apply certify 87541 18
  · change (18 : ZMod 87541) ^ 87540 = 1
    reduce_mod_char
  · refine .step 2 2 21885 prime_2 ?_ ?_
    · change (18 : ZMod 87541) ^ 43770 ≠ 1
      reduce_mod_char; decide
    refine .step 3 1 7295 prime_3 ?_ ?_
    · change (18 : ZMod 87541) ^ 29180 ≠ 1
      reduce_mod_char; decide
    refine .step 5 1 1459 prime_5 ?_ ?_
    · change (18 : ZMod 87541) ^ 17508 ≠ 1
      reduce_mod_char; decide
    refine .step 1459 1 1 prime_1459 ?_ ?_
    · change (18 : ZMod 87541) ^ 60 ≠ 1
      reduce_mod_char; decide
    exact .one

private theorem prime_151 : Nat.Prime 151 := by
  apply certify 151 6
  · change (6 : ZMod 151) ^ 150 = 1
    reduce_mod_char
  · refine .step 2 1 75 prime_2 ?_ ?_
    · change (6 : ZMod 151) ^ 75 ≠ 1
      reduce_mod_char; decide
    refine .step 3 1 25 prime_3 ?_ ?_
    · change (6 : ZMod 151) ^ 50 ≠ 1
      reduce_mod_char; decide
    refine .step 5 2 1 prime_5 ?_ ?_
    · change (6 : ZMod 151) ^ 30 ≠ 1
      reduce_mod_char; decide
    exact .one

private theorem prime_271499 : Nat.Prime 271499 := by
  apply certify 271499 2
  · change (2 : ZMod 271499) ^ 271498 = 1
    reduce_mod_char
  · refine .step 2 1 135749 prime_2 ?_ ?_
    · change (2 : ZMod 271499) ^ 135749 ≠ 1
      reduce_mod_char; decide
    refine .step 29 1 4681 prime_29 ?_ ?_
    · change (2 : ZMod 271499) ^ 9362 ≠ 1
      reduce_mod_char; decide
    refine .step 31 1 151 prime_31 ?_ ?_
    · change (2 : ZMod 271499) ^ 8758 ≠ 1
      reduce_mod_char; decide
    refine .step 151 1 1 prime_151 ?_ ?_
    · change (2 : ZMod 271499) ^ 1798 ≠ 1
      reduce_mod_char; decide
    exact .one

private theorem prime_41 : Nat.Prime 41 := by norm_num

private theorem prime_239 : Nat.Prime 239 := by
  apply certify 239 7
  · change (7 : ZMod 239) ^ 238 = 1
    reduce_mod_char
  · refine .step 2 1 119 prime_2 ?_ ?_
    · change (7 : ZMod 239) ^ 119 ≠ 1
      reduce_mod_char; decide
    refine .step 7 1 17 prime_7 ?_ ?_
    · change (7 : ZMod 239) ^ 34 ≠ 1
      reduce_mod_char; decide
    refine .step 17 1 1 prime_17 ?_ ?_
    · change (7 : ZMod 239) ^ 14 ≠ 1
      reduce_mod_char; decide
    exact .one

private theorem prime_9093473 : Nat.Prime 9093473 := by
  apply certify 9093473 3
  · change (3 : ZMod 9093473) ^ 9093472 = 1
    reduce_mod_char
  · refine .step 2 5 284171 prime_2 ?_ ?_
    · change (3 : ZMod 9093473) ^ 4546736 ≠ 1
      reduce_mod_char; decide
    refine .step 29 1 9799 prime_29 ?_ ?_
    · change (3 : ZMod 9093473) ^ 313568 ≠ 1
      reduce_mod_char; decide
    refine .step 41 1 239 prime_41 ?_ ?_
    · change (3 : ZMod 9093473) ^ 221792 ≠ 1
      reduce_mod_char; decide
    refine .step 239 1 1 prime_239 ?_ ?_
    · change (3 : ZMod 9093473) ^ 38048 ≠ 1
      reduce_mod_char; decide
    exact .one

private theorem prime_659 : Nat.Prime 659 := by
  apply certify 659 2
  · change (2 : ZMod 659) ^ 658 = 1
    reduce_mod_char
  · refine .step 2 1 329 prime_2 ?_ ?_
    · change (2 : ZMod 659) ^ 329 ≠ 1
      reduce_mod_char; decide
    refine .step 7 1 47 prime_7 ?_ ?_
    · change (2 : ZMod 659) ^ 94 ≠ 1
      reduce_mod_char; decide
    refine .step 47 1 1 prime_47 ?_ ?_
    · change (2 : ZMod 659) ^ 14 ≠ 1
      reduce_mod_char; decide
    exact .one

private theorem prime_1319 : Nat.Prime 1319 := by
  apply certify 1319 13
  · change (13 : ZMod 1319) ^ 1318 = 1
    reduce_mod_char
  · refine .step 2 1 659 prime_2 ?_ ?_
    · change (13 : ZMod 1319) ^ 659 ≠ 1
      reduce_mod_char; decide
    refine .step 659 1 1 prime_659 ?_ ?_
    · change (13 : ZMod 1319) ^ 2 ≠ 1
      reduce_mod_char; decide
    exact .one

private theorem prime_107 : Nat.Prime 107 := by
  apply certify 107 2
  · change (2 : ZMod 107) ^ 106 = 1
    reduce_mod_char
  · refine .step 2 1 53 prime_2 ?_ ?_
    · change (2 : ZMod 107) ^ 53 ≠ 1
      reduce_mod_char; decide
    refine .step 53 1 1 prime_53 ?_ ?_
    · change (2 : ZMod 107) ^ 2 ≠ 1
      reduce_mod_char; decide
    exact .one

private theorem prime_3853 : Nat.Prime 3853 := by
  apply certify 3853 2
  · change (2 : ZMod 3853) ^ 3852 = 1
    reduce_mod_char
  · refine .step 2 2 963 prime_2 ?_ ?_
    · change (2 : ZMod 3853) ^ 1926 ≠ 1
      reduce_mod_char; decide
    refine .step 3 2 107 prime_3 ?_ ?_
    · change (2 : ZMod 3853) ^ 1284 ≠ 1
      reduce_mod_char; decide
    refine .step 107 1 1 prime_107 ?_ ?_
    · change (2 : ZMod 3853) ^ 36 ≠ 1
      reduce_mod_char; decide
    exact .one

private theorem prime_2937457847 : Nat.Prime 2937457847 := by
  apply certify 2937457847 5
  · change (5 : ZMod 2937457847) ^ 2937457846 = 1
    reduce_mod_char
  · refine .step 2 1 1468728923 prime_2 ?_ ?_
    · change (5 : ZMod 2937457847) ^ 1468728923 ≠ 1
      reduce_mod_char; decide
    refine .step 17 2 5082107 prime_17 ?_ ?_
    · change (5 : ZMod 2937457847) ^ 172791638 ≠ 1
      reduce_mod_char; decide
    refine .step 1319 1 3853 prime_1319 ?_ ?_
    · change (5 : ZMod 2937457847) ^ 2227034 ≠ 1
      reduce_mod_char; decide
    refine .step 3853 1 1 prime_3853 ?_ ?_
    · change (5 : ZMod 2937457847) ^ 762382 ≠ 1
      reduce_mod_char; decide
    exact .one

private theorem prime_96536252662529165264864710423483 : Nat.Prime 96536252662529165264864710423483 := by
  apply certify 96536252662529165264864710423483 2
  · change (2 : ZMod 96536252662529165264864710423483) ^ 96536252662529165264864710423482 = 1
    reduce_mod_char
  · refine .step 2 1 48268126331264582632432355211741 prime_2 ?_ ?_
    · change (2 : ZMod 96536252662529165264864710423483) ^ 48268126331264582632432355211741 ≠ 1
      reduce_mod_char; decide
    refine .step 3 1 16089375443754860877477451737247 prime_3 ?_ ?_
    · change (2 : ZMod 96536252662529165264864710423483) ^ 32178750887509721754954903474494 ≠ 1
      reduce_mod_char; decide
    refine .step 25343 1 634864674417190580336876129 prime_25343 ?_ ?_
    · change (2 : ZMod 96536252662529165264864710423483) ^ 3809188046503143482021256774 ≠ 1
      reduce_mod_char; decide
    refine .step 87541 1 7252198106226688983869 prime_87541 ?_ ?_
    · change (2 : ZMod 96536252662529165264864710423483) ^ 1102754739636617873509152402 ≠ 1
      reduce_mod_char; decide
    refine .step 271499 1 26711693620332631 prime_271499 ?_ ?_
    · change (2 : ZMod 96536252662529165264864710423483) ^ 355567617790596522509713518 ≠ 1
      reduce_mod_char; decide
    refine .step 9093473 1 2937457847 prime_9093473 ?_ ?_
    · change (2 : ZMod 96536252662529165264864710423483) ^ 10615993764156903007779834 ≠ 1
      reduce_mod_char; decide
    refine .step 2937457847 1 1 prime_2937457847 ?_ ?_
    · change (2 : ZMod 96536252662529165264864710423483) ^ 32863876756945055581206 ≠ 1
      reduce_mod_char; decide
    exact .one

private theorem prime_1379316705267519754311797629892935674836339 : Nat.Prime 1379316705267519754311797629892935674836339 := by
  apply certify 1379316705267519754311797629892935674836339 2
  · change (2 : ZMod 1379316705267519754311797629892935674836339) ^ 1379316705267519754311797629892935674836338 = 1
    reduce_mod_char
  · refine .step 2 1 689658352633759877155898814946467837418169 prime_2 ?_ ?_
    · change (2 : ZMod 1379316705267519754311797629892935674836339) ^ 689658352633759877155898814946467837418169 ≠ 1
      reduce_mod_char; decide
    refine .step 11 1 62696213875796352468718074086042530674379 prime_11 ?_ ?_
    · change (2 : ZMod 1379316705267519754311797629892935674836339) ^ 125392427751592704937436148172085061348758 ≠ 1
      reduce_mod_char; decide
    refine .step 73 1 858852244873922636557781836795103159923 prime_73 ?_ ?_
    · change (2 : ZMod 1379316705267519754311797629892935674836339) ^ 18894749387226298004271200409492269518306 ≠ 1
      reduce_mod_char; decide
    refine .step 8896681 1 96536252662529165264864710423483 prime_8896681 ?_ ?_
    · change (2 : ZMod 1379316705267519754311797629892935674836339) ^ 155037221776021839415372724940113698 ≠ 1
      reduce_mod_char; decide
    refine .step 96536252662529165264864710423483 1 1 prime_96536252662529165264864710423483 ?_ ?_
    · change (2 : ZMod 1379316705267519754311797629892935674836339) ^ 14288069686 ≠ 1
      reduce_mod_char; decide
    exact .one

theorem p_prime : Nat.Prime 39402006196394479212279040100143613805079739270465446667942016302510335090733374821991058588468813285362163948757367 := by
  apply certify 39402006196394479212279040100143613805079739270465446667942016302510335090733374821991058588468813285362163948757367 3
  · change (3 : ZMod 39402006196394479212279040100143613805079739270465446667942016302510335090733374821991058588468813285362163948757367) ^ 39402006196394479212279040100143613805079739270465446667942016302510335090733374821991058588468813285362163948757366 = 1
    reduce_mod_char
  · refine .step 2 1 19701003098197239606139520050071806902539869635232723333971008151255167545366687410995529294234406642681081974378683 prime_2 ?_ ?_
    · change (3 : ZMod 39402006196394479212279040100143613805079739270465446667942016302510335090733374821991058588468813285362163948757367) ^ 19701003098197239606139520050071806902539869635232723333971008151255167545366687410995529294234406642681081974378683 ≠ 1
      reduce_mod_char; decide
    refine .step 3 1 6567001032732413202046506683357268967513289878410907777990336050418389181788895803665176431411468880893693991459561 prime_3 ?_ ?_
    · change (3 : ZMod 39402006196394479212279040100143613805079739270465446667942016302510335090733374821991058588468813285362163948757367) ^ 13134002065464826404093013366714537935026579756821815555980672100836778363577791607330352862822937761787387982919122 ≠ 1
      reduce_mod_char; decide
    refine .step 7 2 134020429239437004123398095578719774847209997518589954652864001028946717995691751095207682273703446548850897784889 prime_7 ?_ ?_
    · change (3 : ZMod 39402006196394479212279040100143613805079739270465446667942016302510335090733374821991058588468813285362163948757367) ^ 5628858028056354173182720014306230543582819895780778095420288043215762155819053545998722655495544755051737706965338 ≠ 1
      reduce_mod_char; decide
    refine .step 23 2 253346747144493391537614547407787854153516063362173827321103971699332170124181003960695051557095362096126460841 prime_23 ?_ ?_
    · change (3 : ZMod 39402006196394479212279040100143613805079739270465446667942016302510335090733374821991058588468813285362163948757367) ^ 1713130704191064313577349569571461469786075620455019420345305056630884134379711948782219938629078838494007128206842 ≠ 1
      reduce_mod_char; decide
    refine .step 5704241 1 44413752354518925749738580015779111393350327127162724597558899019051293611925057857950786363531162532601 prime_5704241 ?_ ?_
    · change (3 : ZMod 39402006196394479212279040100143613805079739270465446667942016302510335090733374821991058588468813285362163948757367) ^ 6907493248688910446153842395534062078562202976779109905759945328836971490288256548415653999974547584045303126 ≠ 1
      reduce_mod_char; decide
    refine .step 6563171833 1 6767117102009132441640063336702083782445183334446871337546298099346333785365186226101782205697 prime_6563171833 ?_ ?_
    · change (3 : ZMod 39402006196394479212279040100143613805079739270465446667942016302510335090733374821991058588468813285362163948757367) ^ 6003500624237652686836035807344618369232286908259811010183864601326267772994535708050698935352530070708902 ≠ 1
      reduce_mod_char; decide
    refine .step 813902790348402718511 1 8314404597522477195418970693528537231330048552965649793891779066088286927 prime_813902790348402718511 ?_ ?_
    · change (3 : ZMod 39402006196394479212279040100143613805079739270465446667942016302510335090733374821991058588468813285362163948757367) ^ 48411194387880016336075191262784499570300458899545061677783035186334179908853462838269363763306 ≠ 1
      reduce_mod_char; decide
    refine .step 6027915536562642233833791536693 1 1379316705267519754311797629892935674836339 prime_6027915536562642233833791536693 ?_ ?_
    · change (3 : ZMod 39402006196394479212279040100143613805079739270465446667942016302510335090733374821991058588468813285362163948757367) ^ 6536588968010503024683438854096525169721153863130040369504042849246742591538131296862 ≠ 1
      reduce_mod_char; decide
    refine .step 1379316705267519754311797629892935674836339 1 1 prime_1379316705267519754311797629892935674836339 ?_ ?_
    · change (3 : ZMod 39402006196394479212279040100143613805079739270465446667942016302510335090733374821991058588468813285362163948757367) ^ 28566322763960452117393030595834309730894468990509444755324323472950348594 ≠ 1
      reduce_mod_char; decide
    exact .one

private theorem prime_157 : Nat.Prime 157 := by
  apply certify 157 5
  · change (5 : ZMod 157) ^ 156 = 1
    reduce_mod_char
  · refine .step 2 2 39 prime_2 ?_ ?_
    · change (5 : ZMod 157) ^ 78 ≠ 1
      reduce_mod_char; decide
    refine .step 3 1 13 prime_3 ?_ ?_
    · change (5 : ZMod 157) ^ 52 ≠ 1
      reduce_mod_char; decide
    refine .step 13 1 1 prime_13 ?_ ?_
    · change (5 : ZMod 157) ^ 12 ≠ 1
      reduce_mod_char; decide
    exact .one

private theorem prime_1571 : Nat.Prime 1571 := by
  apply certify 1571 2
  · change (2 : ZMod 1571) ^ 1570 = 1
    reduce_mod_char
  · refine .step 2 1 785 prime_2 ?_ ?_
    · change (2 : ZMod 1571) ^ 785 ≠ 1
      reduce_mod_char; decide
    refine .step 5 1 157 prime_5 ?_ ?_
    · change (2 : ZMod 1571) ^ 314 ≠ 1
      reduce_mod_char; decide
    refine .step 157 1 1 prime_157 ?_ ?_
    · change (2 : ZMod 1571) ^ 10 ≠ 1
      reduce_mod_char; decide
    exact .one

private theorem prime_83 : Nat.Prime 83 := by norm_num

private theorem prime_15937 : Nat.Prime 15937 := by
  apply certify 15937 7
  · change (7 : ZMod 15937) ^ 15936 = 1
    reduce_mod_char
  · refine .step 2 6 249 prime_2 ?_ ?_
    · change (7 : ZMod 15937) ^ 7968 ≠ 1
      reduce_mod_char; decide
    refine .step 3 1 83 prime_3 ?_ ?_
    · change (7 : ZMod 15937) ^ 5312 ≠ 1
      reduce_mod_char; decide
    refine .step 83 1 1 prime_83 ?_ ?_
    · change (7 : ZMod 15937) ^ 192 ≠ 1
      reduce_mod_char; decide
    exact .one

private theorem prime_2029 : Nat.Prime 2029 := by
  apply certify 2029 2
  · change (2 : ZMod 2029) ^ 2028 = 1
    reduce_mod_char
  · refine .step 2 2 507 prime_2 ?_ ?_
    · change (2 : ZMod 2029) ^ 1014 ≠ 1
      reduce_mod_char; decide
    refine .step 3 1 169 prime_3 ?_ ?_
    · change (2 : ZMod 2029) ^ 676 ≠ 1
      reduce_mod_char; decide
    refine .step 13 2 1 prime_13 ?_ ?_
    · change (2 : ZMod 2029) ^ 156 ≠ 1
      reduce_mod_char; decide
    exact .one

private theorem prime_8117 : Nat.Prime 8117 := by
  apply certify 8117 2
  · change (2 : ZMod 8117) ^ 8116 = 1
    reduce_mod_char
  · refine .step 2 2 2029 prime_2 ?_ ?_
    · change (2 : ZMod 8117) ^ 4058 ≠ 1
      reduce_mod_char; decide
    refine .step 2029 1 1 prime_2029 ?_ ?_
    · change (2 : ZMod 8117) ^ 4 ≠ 1
      reduce_mod_char; decide
    exact .one

private theorem prime_194809 : Nat.Prime 194809 := by
  apply certify 194809 7
  · change (7 : ZMod 194809) ^ 194808 = 1
    reduce_mod_char
  · refine .step 2 3 24351 prime_2 ?_ ?_
    · change (7 : ZMod 194809) ^ 97404 ≠ 1
      reduce_mod_char; decide
    refine .step 3 1 8117 prime_3 ?_ ?_
    · change (7 : ZMod 194809) ^ 64936 ≠ 1
      reduce_mod_char; decide
    refine .step 8117 1 1 prime_8117 ?_ ?_
    · change (7 : ZMod 194809) ^ 24 ≠ 1
      reduce_mod_char; decide
    exact .one

private theorem prime_1948091 : Nat.Prime 1948091 := by
  apply certify 1948091 2
  · change (2 : ZMod 1948091) ^ 1948090 = 1
    reduce_mod_char
  · refine .step 2 1 974045 prime_2 ?_ ?_
    · change (2 : ZMod 1948091) ^ 974045 ≠ 1
      reduce_mod_char; decide
    refine .step 5 1 194809 prime_5 ?_ ?_
    · change (2 : ZMod 1948091) ^ 389618 ≠ 1
      reduce_mod_char; decide
    refine .step 194809 1 1 prime_194809 ?_ ?_
    · change (2 : ZMod 1948091) ^ 10 ≠ 1
      reduce_mod_char; decide
    exact .one

private theorem prime_1879 : Nat.Prime 1879 := by
  apply certify 1879 6
  · change (6 : ZMod 1879) ^ 1878 = 1
    reduce_mod_char
  · refine .step 2 1 939 prime_2 ?_ ?_
    · change (6 : ZMod 1879) ^ 939 ≠ 1
      reduce_mod_char; decide
    refine .step 3 1 313 prime_3 ?_ ?_
    · change (6 : ZMod 1879) ^ 626 ≠ 1
      reduce_mod_char; decide
    refine .step 313 1 1 prime_313 ?_ ?_
    · change (6 : ZMod 1879) ^ 6 ≠ 1
      reduce_mod_char; decide
    exact .one

private theorem prime_7517 : Nat.Prime 7517 := by
  apply certify 7517 2
  · change (2 : ZMod 7517) ^ 7516 = 1
    reduce_mod_char
  · refine .step 2 2 1879 prime_2 ?_ ?_
    · change (2 : ZMod 7517) ^ 3758 ≠ 1
      reduce_mod_char; decide
    refine .step 1879 1 1 prime_1879 ?_ ?_
    · change (2 : ZMod 7517) ^ 4 ≠ 1
      reduce_mod_char; decide
    exact .one

private theorem prime_7351 : Nat.Prime 7351 := by
  apply certify 7351 6
  · change (6 : ZMod 7351) ^ 7350 = 1
    reduce_mod_char
  · refine .step 2 1 3675 prime_2 ?_ ?_
    · change (6 : ZMod 7351) ^ 3675 ≠ 1
      reduce_mod_char; decide
    refine .step 3 1 1225 prime_3 ?_ ?_
    · change (6 : ZMod 7351) ^ 2450 ≠ 1
      reduce_mod_char; decide
    refine .step 5 2 49 prime_5 ?_ ?_
    · change (6 : ZMod 7351) ^ 1470 ≠ 1
      reduce_mod_char; decide
    refine .step 7 2 1 prime_7 ?_ ?_
    · change (6 : ZMod 7351) ^ 1050 ≠ 1
      reduce_mod_char; decide
    exact .one

private theorem prime_71 : Nat.Prime 71 := by norm_num

private theorem prime_8521 : Nat.Prime 8521 := by
  apply certify 8521 13
  · change (13 : ZMod 8521) ^ 8520 = 1
    reduce_mod_char
  · refine .step 2 3 1065 prime_2 ?_ ?_
    · change (13 : ZMod 8521) ^ 4260 ≠ 1
      reduce_mod_char; decide
    refine .step 3 1 355 prime_3 ?_ ?_
    · change (13 : ZMod 8521) ^ 2840 ≠ 1
      reduce_mod_char; decide
    refine .step 5 1 71 prime_5 ?_ ?_
    · change (13 : ZMod 8521) ^ 1704 ≠ 1
      reduce_mod_char; decide
    refine .step 71 1 1 prime_71 ?_ ?_
    · change (13 : ZMod 8521) ^ 120 ≠ 1
      reduce_mod_char; decide
    exact .one

private theorem prime_3632996519 : Nat.Prime 3632996519 := by
  apply certify 3632996519 11
  · change (11 : ZMod 3632996519) ^ 3632996518 = 1
    reduce_mod_char
  · refine .step 2 1 1816498259 prime_2 ?_ ?_
    · change (11 : ZMod 3632996519) ^ 1816498259 ≠ 1
      reduce_mod_char; decide
    refine .step 29 1 62637871 prime_29 ?_ ?_
    · change (11 : ZMod 3632996519) ^ 125275742 ≠ 1
      reduce_mod_char; decide
    refine .step 7351 1 8521 prime_7351 ?_ ?_
    · change (11 : ZMod 3632996519) ^ 494218 ≠ 1
      reduce_mod_char; decide
    refine .step 8521 1 1 prime_8521 ?_ ?_
    · change (11 : ZMod 3632996519) ^ 426358 ≠ 1
      reduce_mod_char; decide
    exact .one

private theorem prime_2470437632921 : Nat.Prime 2470437632921 := by
  apply certify 2470437632921 3
  · change (3 : ZMod 2470437632921) ^ 2470437632920 = 1
    reduce_mod_char
  · refine .step 2 3 308804704115 prime_2 ?_ ?_
    · change (3 : ZMod 2470437632921) ^ 1235218816460 ≠ 1
      reduce_mod_char; decide
    refine .step 5 1 61760940823 prime_5 ?_ ?_
    · change (3 : ZMod 2470437632921) ^ 494087526584 ≠ 1
      reduce_mod_char; decide
    refine .step 17 1 3632996519 prime_17 ?_ ?_
    · change (3 : ZMod 2470437632921) ^ 145319860760 ≠ 1
      reduce_mod_char; decide
    refine .step 3632996519 1 1 prime_3632996519 ?_ ?_
    · change (3 : ZMod 2470437632921) ^ 680 ≠ 1
      reduce_mod_char; decide
    exact .one

private theorem prime_216569 : Nat.Prime 216569 := by
  apply certify 216569 3
  · change (3 : ZMod 216569) ^ 216568 = 1
    reduce_mod_char
  · refine .step 2 3 27071 prime_2 ?_ ?_
    · change (3 : ZMod 216569) ^ 108284 ≠ 1
      reduce_mod_char; decide
    refine .step 11 1 2461 prime_11 ?_ ?_
    · change (3 : ZMod 216569) ^ 19688 ≠ 1
      reduce_mod_char; decide
    refine .step 23 1 107 prime_23 ?_ ?_
    · change (3 : ZMod 216569) ^ 9416 ≠ 1
      reduce_mod_char; decide
    refine .step 107 1 1 prime_107 ?_ ?_
    · change (3 : ZMod 216569) ^ 2024 ≠ 1
      reduce_mod_char; decide
    exact .one

private theorem prime_43 : Nat.Prime 43 := by norm_num

private theorem prime_1291 : Nat.Prime 1291 := by
  apply certify 1291 2
  · change (2 : ZMod 1291) ^ 1290 = 1
    reduce_mod_char
  · refine .step 2 1 645 prime_2 ?_ ?_
    · change (2 : ZMod 1291) ^ 645 ≠ 1
      reduce_mod_char; decide
    refine .step 3 1 215 prime_3 ?_ ?_
    · change (2 : ZMod 1291) ^ 430 ≠ 1
      reduce_mod_char; decide
    refine .step 5 1 43 prime_5 ?_ ?_
    · change (2 : ZMod 1291) ^ 258 ≠ 1
      reduce_mod_char; decide
    refine .step 43 1 1 prime_43 ?_ ?_
    · change (2 : ZMod 1291) ^ 30 ≠ 1
      reduce_mod_char; decide
    exact .one

private theorem prime_89 : Nat.Prime 89 := by norm_num

private theorem prime_179 : Nat.Prime 179 := by
  apply certify 179 2
  · change (2 : ZMod 179) ^ 178 = 1
    reduce_mod_char
  · refine .step 2 1 89 prime_2 ?_ ?_
    · change (2 : ZMod 179) ^ 89 ≠ 1
      reduce_mod_char; decide
    refine .step 89 1 1 prime_89 ?_ ?_
    · change (2 : ZMod 179) ^ 2 ≠ 1
      reduce_mod_char; decide
    exact .one

private theorem prime_359 : Nat.Prime 359 := by
  apply certify 359 7
  · change (7 : ZMod 359) ^ 358 = 1
    reduce_mod_char
  · refine .step 2 1 179 prime_2 ?_ ?_
    · change (7 : ZMod 359) ^ 179 ≠ 1
      reduce_mod_char; decide
    refine .step 179 1 1 prime_179 ?_ ?_
    · change (7 : ZMod 359) ^ 2 ≠ 1
      reduce_mod_char; decide
    exact .one

private theorem prime_8461 : Nat.Prime 8461 := by
  apply certify 8461 6
  · change (6 : ZMod 8461) ^ 8460 = 1
    reduce_mod_char
  · refine .step 2 2 2115 prime_2 ?_ ?_
    · change (6 : ZMod 8461) ^ 4230 ≠ 1
      reduce_mod_char; decide
    refine .step 3 2 235 prime_3 ?_ ?_
    · change (6 : ZMod 8461) ^ 2820 ≠ 1
      reduce_mod_char; decide
    refine .step 5 1 47 prime_5 ?_ ?_
    · change (6 : ZMod 8461) ^ 1692 ≠ 1
      reduce_mod_char; decide
    refine .step 47 1 1 prime_47 ?_ ?_
    · change (6 : ZMod 8461) ^ 180 ≠ 1
      reduce_mod_char; decide
    exact .one

private theorem prime_101533 : Nat.Prime 101533 := by
  apply certify 101533 5
  · change (5 : ZMod 101533) ^ 101532 = 1
    reduce_mod_char
  · refine .step 2 2 25383 prime_2 ?_ ?_
    · change (5 : ZMod 101533) ^ 50766 ≠ 1
      reduce_mod_char; decide
    refine .step 3 1 8461 prime_3 ?_ ?_
    · change (5 : ZMod 101533) ^ 33844 ≠ 1
      reduce_mod_char; decide
    refine .step 8461 1 1 prime_8461 ?_ ?_
    · change (5 : ZMod 101533) ^ 12 ≠ 1
      reduce_mod_char; decide
    exact .one

private theorem prime_291602777 : Nat.Prime 291602777 := by
  apply certify 291602777 3
  · change (3 : ZMod 291602777) ^ 291602776 = 1
    reduce_mod_char
  · refine .step 2 3 36450347 prime_2 ?_ ?_
    · change (3 : ZMod 291602777) ^ 145801388 ≠ 1
      reduce_mod_char; decide
    refine .step 359 1 101533 prime_359 ?_ ?_
    · change (3 : ZMod 291602777) ^ 812264 ≠ 1
      reduce_mod_char; decide
    refine .step 101533 1 1 prime_101533 ?_ ?_
    · change (3 : ZMod 291602777) ^ 2872 ≠ 1
      reduce_mod_char; decide
    exact .one

private theorem prime_7529183702141 : Nat.Prime 7529183702141 := by
  apply certify 7529183702141 2
  · change (2 : ZMod 7529183702141) ^ 7529183702140 = 1
    reduce_mod_char
  · refine .step 2 2 1882295925535 prime_2 ?_ ?_
    · change (2 : ZMod 7529183702141) ^ 3764591851070 ≠ 1
      reduce_mod_char; decide
    refine .step 5 1 376459185107 prime_5 ?_ ?_
    · change (2 : ZMod 7529183702141) ^ 1505836740428 ≠ 1
      reduce_mod_char; decide
    refine .step 1291 1 291602777 prime_1291 ?_ ?_
    · change (2 : ZMod 7529183702141) ^ 5832055540 ≠ 1
      reduce_mod_char; decide
    refine .step 291602777 1 1 prime_291602777 ?_ ?_
    · change (2 : ZMod 7529183702141) ^ 25820 ≠ 1
      reduce_mod_char; decide
    exact .one

private theorem prime_2729603952406342859347 : Nat.Prime 2729603952406342859347 := by
  apply certify 2729603952406342859347 2
  · change (2 : ZMod 2729603952406342859347) ^ 2729603952406342859346 = 1
    reduce_mod_char
  · refine .step 2 1 1364801976203171429673 prime_2 ?_ ?_
    · change (2 : ZMod 2729603952406342859347) ^ 1364801976203171429673 ≠ 1
      reduce_mod_char; decide
    refine .step 3 3 50548221340858201099 prime_3 ?_ ?_
    · change (2 : ZMod 2729603952406342859347) ^ 909867984135447619782 ≠ 1
      reduce_mod_char; decide
    refine .step 31 1 1630587785188974229 prime_31 ?_ ?_
    · change (2 : ZMod 2729603952406342859347) ^ 88051740400204608366 ≠ 1
      reduce_mod_char; decide
    refine .step 216569 1 7529183702141 prime_216569 ?_ ?_
    · change (2 : ZMod 2729603952406342859347) ^ 12603853517384034 ≠ 1
      reduce_mod_char; decide
    refine .step 7529183702141 1 1 prime_7529183702141 ?_ ?_
    · change (2 : ZMod 2729603952406342859347) ^ 362536506 ≠ 1
      reduce_mod_char; decide
    exact .one

private theorem prime_647 : Nat.Prime 647 := by
  apply certify 647 5
  · change (5 : ZMod 647) ^ 646 = 1
    reduce_mod_char
  · refine .step 2 1 323 prime_2 ?_ ?_
    · change (5 : ZMod 647) ^ 323 ≠ 1
      reduce_mod_char; decide
    refine .step 17 1 19 prime_17 ?_ ?_
    · change (5 : ZMod 647) ^ 38 ≠ 1
      reduce_mod_char; decide
    refine .step 19 1 1 prime_19 ?_ ?_
    · change (5 : ZMod 647) ^ 34 ≠ 1
      reduce_mod_char; decide
    exact .one

private theorem prime_79 : Nat.Prime 79 := by norm_num

private theorem prime_1129 : Nat.Prime 1129 := by
  apply certify 1129 11
  · change (11 : ZMod 1129) ^ 1128 = 1
    reduce_mod_char
  · refine .step 2 3 141 prime_2 ?_ ?_
    · change (11 : ZMod 1129) ^ 564 ≠ 1
      reduce_mod_char; decide
    refine .step 3 1 47 prime_3 ?_ ?_
    · change (11 : ZMod 1129) ^ 376 ≠ 1
      reduce_mod_char; decide
    refine .step 47 1 1 prime_47 ?_ ?_
    · change (11 : ZMod 1129) ^ 24 ≠ 1
      reduce_mod_char; decide
    exact .one

private theorem prime_271 : Nat.Prime 271 := by
  apply certify 271 6
  · change (6 : ZMod 271) ^ 270 = 1
    reduce_mod_char
  · refine .step 2 1 135 prime_2 ?_ ?_
    · change (6 : ZMod 271) ^ 135 ≠ 1
      reduce_mod_char; decide
    refine .step 3 3 5 prime_3 ?_ ?_
    · change (6 : ZMod 271) ^ 90 ≠ 1
      reduce_mod_char; decide
    refine .step 5 1 1 prime_5 ?_ ?_
    · change (6 : ZMod 271) ^ 54 ≠ 1
      reduce_mod_char; decide
    exact .one

private theorem prime_11383 : Nat.Prime 11383 := by
  apply certify 11383 5
  · change (5 : ZMod 11383) ^ 11382 = 1
    reduce_mod_char
  · refine .step 2 1 5691 prime_2 ?_ ?_
    · change (5 : ZMod 11383) ^ 5691 ≠ 1
      reduce_mod_char; decide
    refine .step 3 1 1897 prime_3 ?_ ?_
    · change (5 : ZMod 11383) ^ 3794 ≠ 1
      reduce_mod_char; decide
    refine .step 7 1 271 prime_7 ?_ ?_
    · change (5 : ZMod 11383) ^ 1626 ≠ 1
      reduce_mod_char; decide
    refine .step 271 1 1 prime_271 ?_ ?_
    · change (5 : ZMod 11383) ^ 42 ≠ 1
      reduce_mod_char; decide
    exact .one

private theorem prime_455321 : Nat.Prime 455321 := by
  apply certify 455321 6
  · change (6 : ZMod 455321) ^ 455320 = 1
    reduce_mod_char
  · refine .step 2 3 56915 prime_2 ?_ ?_
    · change (6 : ZMod 455321) ^ 227660 ≠ 1
      reduce_mod_char; decide
    refine .step 5 1 11383 prime_5 ?_ ?_
    · change (6 : ZMod 455321) ^ 91064 ≠ 1
      reduce_mod_char; decide
    refine .step 11383 1 1 prime_11383 ?_ ?_
    · change (6 : ZMod 455321) ^ 40 ≠ 1
      reduce_mod_char; decide
    exact .one

private theorem prime_8195779 : Nat.Prime 8195779 := by
  apply certify 8195779 2
  · change (2 : ZMod 8195779) ^ 8195778 = 1
    reduce_mod_char
  · refine .step 2 1 4097889 prime_2 ?_ ?_
    · change (2 : ZMod 8195779) ^ 4097889 ≠ 1
      reduce_mod_char; decide
    refine .step 3 2 455321 prime_3 ?_ ?_
    · change (2 : ZMod 8195779) ^ 2731926 ≠ 1
      reduce_mod_char; decide
    refine .step 455321 1 1 prime_455321 ?_ ?_
    · change (2 : ZMod 8195779) ^ 18 ≠ 1
      reduce_mod_char; decide
    exact .one

private theorem prime_239764629730793 : Nat.Prime 239764629730793 := by
  apply certify 239764629730793 3
  · change (3 : ZMod 239764629730793) ^ 239764629730792 = 1
    reduce_mod_char
  · refine .step 2 3 29970578716349 prime_2 ?_ ?_
    · change (3 : ZMod 239764629730793) ^ 119882314865396 ≠ 1
      reduce_mod_char; decide
    refine .step 41 1 730989724789 prime_41 ?_ ?_
    · change (3 : ZMod 239764629730793) ^ 5847917798312 ≠ 1
      reduce_mod_char; decide
    refine .step 79 1 9253034491 prime_79 ?_ ?_
    · change (3 : ZMod 239764629730793) ^ 3034995313048 ≠ 1
      reduce_mod_char; decide
    refine .step 1129 1 8195779 prime_1129 ?_ ?_
    · change (3 : ZMod 239764629730793) ^ 212369025448 ≠ 1
      reduce_mod_char; decide
    refine .step 8195779 1 1 prime_8195779 ?_ ?_
    · change (3 : ZMod 239764629730793) ^ 29254648 ≠ 1
      reduce_mod_char; decide
    exact .one

private theorem prime_109 : Nat.Prime 109 := by
  apply certify 109 6
  · change (6 : ZMod 109) ^ 108 = 1
    reduce_mod_char
  · refine .step 2 2 27 prime_2 ?_ ?_
    · change (6 : ZMod 109) ^ 54 ≠ 1
      reduce_mod_char; decide
    refine .step 3 3 1 prime_3 ?_ ?_
    · change (6 : ZMod 109) ^ 36 ≠ 1
      reduce_mod_char; decide
    exact .one

private theorem prime_37 : Nat.Prime 37 := by norm_num

private theorem prime_1259 : Nat.Prime 1259 := by
  apply certify 1259 2
  · change (2 : ZMod 1259) ^ 1258 = 1
    reduce_mod_char
  · refine .step 2 1 629 prime_2 ?_ ?_
    · change (2 : ZMod 1259) ^ 629 ≠ 1
      reduce_mod_char; decide
    refine .step 17 1 37 prime_17 ?_ ?_
    · change (2 : ZMod 1259) ^ 74 ≠ 1
      reduce_mod_char; decide
    refine .step 37 1 1 prime_37 ?_ ?_
    · change (2 : ZMod 1259) ^ 34 ≠ 1
      reduce_mod_char; decide
    exact .one

private theorem prime_367 : Nat.Prime 367 := by
  apply certify 367 6
  · change (6 : ZMod 367) ^ 366 = 1
    reduce_mod_char
  · refine .step 2 1 183 prime_2 ?_ ?_
    · change (6 : ZMod 367) ^ 183 ≠ 1
      reduce_mod_char; decide
    refine .step 3 1 61 prime_3 ?_ ?_
    · change (6 : ZMod 367) ^ 122 ≠ 1
      reduce_mod_char; decide
    refine .step 61 1 1 prime_61 ?_ ?_
    · change (6 : ZMod 367) ^ 6 ≠ 1
      reduce_mod_char; decide
    exact .one

private theorem prime_30829 : Nat.Prime 30829 := by
  apply certify 30829 2
  · change (2 : ZMod 30829) ^ 30828 = 1
    reduce_mod_char
  · refine .step 2 2 7707 prime_2 ?_ ?_
    · change (2 : ZMod 30829) ^ 15414 ≠ 1
      reduce_mod_char; decide
    refine .step 3 1 2569 prime_3 ?_ ?_
    · change (2 : ZMod 30829) ^ 10276 ≠ 1
      reduce_mod_char; decide
    refine .step 7 1 367 prime_7 ?_ ?_
    · change (2 : ZMod 30829) ^ 4404 ≠ 1
      reduce_mod_char; decide
    refine .step 367 1 1 prime_367 ?_ ?_
    · change (2 : ZMod 30829) ^ 84 ≠ 1
      reduce_mod_char; decide
    exact .one

private theorem prime_431530838899 : Nat.Prime 431530838899 := by
  apply certify 431530838899 2
  · change (2 : ZMod 431530838899) ^ 431530838898 = 1
    reduce_mod_char
  · refine .step 2 1 215765419449 prime_2 ?_ ?_
    · change (2 : ZMod 431530838899) ^ 215765419449 ≠ 1
      reduce_mod_char; decide
    refine .step 3 1 71921806483 prime_3 ?_ ?_
    · change (2 : ZMod 431530838899) ^ 143843612966 ≠ 1
      reduce_mod_char; decide
    refine .step 17 1 4230694499 prime_17 ?_ ?_
    · change (2 : ZMod 431530838899) ^ 25384166994 ≠ 1
      reduce_mod_char; decide
    refine .step 109 1 38813711 prime_109 ?_ ?_
    · change (2 : ZMod 431530838899) ^ 3958998522 ≠ 1
      reduce_mod_char; decide
    refine .step 1259 1 30829 prime_1259 ?_ ?_
    · change (2 : ZMod 431530838899) ^ 342756822 ≠ 1
      reduce_mod_char; decide
    refine .step 30829 1 1 prime_30829 ?_ ?_
    · change (2 : ZMod 431530838899) ^ 13997562 ≠ 1
      reduce_mod_char; decide
    exact .one

private theorem prime_173 : Nat.Prime 173 := by
  apply certify 173 2
  · change (2 : ZMod 173) ^ 172 = 1
    reduce_mod_char
  · refine .step 2 2 43 prime_2 ?_ ?_
    · change (2 : ZMod 173) ^ 86 ≠ 1
      reduce_mod_char; decide
    refine .step 43 1 1 prime_43 ?_ ?_
    · change (2 : ZMod 173) ^ 4 ≠ 1
      reduce_mod_char; decide
    exact .one

private theorem prime_1039 : Nat.Prime 1039 := by
  apply certify 1039 3
  · change (3 : ZMod 1039) ^ 1038 = 1
    reduce_mod_char
  · refine .step 2 1 519 prime_2 ?_ ?_
    · change (3 : ZMod 1039) ^ 519 ≠ 1
      reduce_mod_char; decide
    refine .step 3 1 173 prime_3 ?_ ?_
    · change (3 : ZMod 1039) ^ 346 ≠ 1
      reduce_mod_char; decide
    refine .step 173 1 1 prime_173 ?_ ?_
    · change (3 : ZMod 1039) ^ 6 ≠ 1
      reduce_mod_char; decide
    exact .one

private theorem prime_87277 : Nat.Prime 87277 := by
  apply certify 87277 5
  · change (5 : ZMod 87277) ^ 87276 = 1
    reduce_mod_char
  · refine .step 2 2 21819 prime_2 ?_ ?_
    · change (5 : ZMod 87277) ^ 43638 ≠ 1
      reduce_mod_char; decide
    refine .step 3 1 7273 prime_3 ?_ ?_
    · change (5 : ZMod 87277) ^ 29092 ≠ 1
      reduce_mod_char; decide
    refine .step 7 1 1039 prime_7 ?_ ?_
    · change (5 : ZMod 87277) ^ 12468 ≠ 1
      reduce_mod_char; decide
    refine .step 1039 1 1 prime_1039 ?_ ?_
    · change (5 : ZMod 87277) ^ 84 ≠ 1
      reduce_mod_char; decide
    exact .one

private theorem prime_349109 : Nat.Prime 349109 := by
  apply certify 349109 2
  · change (2 : ZMod 349109) ^ 349108 = 1
    reduce_mod_char
  · refine .step 2 2 87277 prime_2 ?_ ?_
    · change (2 : ZMod 349109) ^ 174554 ≠ 1
      reduce_mod_char; decide
    refine .step 87277 1 1 prime_87277 ?_ ?_
    · change (2 : ZMod 349109) ^ 4 ≠ 1
      reduce_mod_char; decide
    exact .one

private theorem prime_2753 : Nat.Prime 2753 := by
  apply certify 2753 3
  · change (3 : ZMod 2753) ^ 2752 = 1
    reduce_mod_char
  · refine .step 2 6 43 prime_2 ?_ ?_
    · change (3 : ZMod 2753) ^ 1376 ≠ 1
      reduce_mod_char; decide
    refine .step 43 1 1 prime_43 ?_ ?_
    · change (3 : ZMod 2753) ^ 64 ≠ 1
      reduce_mod_char; decide
    exact .one

private theorem prime_87104921 : Nat.Prime 87104921 := by
  apply certify 87104921 3
  · change (3 : ZMod 87104921) ^ 87104920 = 1
    reduce_mod_char
  · refine .step 2 3 10888115 prime_2 ?_ ?_
    · change (3 : ZMod 87104921) ^ 43552460 ≠ 1
      reduce_mod_char; decide
    refine .step 5 1 2177623 prime_5 ?_ ?_
    · change (3 : ZMod 87104921) ^ 17420984 ≠ 1
      reduce_mod_char; decide
    refine .step 7 1 311089 prime_7 ?_ ?_
    · change (3 : ZMod 87104921) ^ 12443560 ≠ 1
      reduce_mod_char; decide
    refine .step 113 1 2753 prime_113 ?_ ?_
    · change (3 : ZMod 87104921) ^ 770840 ≠ 1
      reduce_mod_char; decide
    refine .step 2753 1 1 prime_2753 ?_ ?_
    · change (3 : ZMod 87104921) ^ 31640 ≠ 1
      reduce_mod_char; decide
    exact .one

private theorem prime_811 : Nat.Prime 811 := by
  apply certify 811 3
  · change (3 : ZMod 811) ^ 810 = 1
    reduce_mod_char
  · refine .step 2 1 405 prime_2 ?_ ?_
    · change (3 : ZMod 811) ^ 405 ≠ 1
      reduce_mod_char; decide
    refine .step 3 4 5 prime_3 ?_ ?_
    · change (3 : ZMod 811) ^ 270 ≠ 1
      reduce_mod_char; decide
    refine .step 5 1 1 prime_5 ?_ ?_
    · change (3 : ZMod 811) ^ 162 ≠ 1
      reduce_mod_char; decide
    exact .one

private theorem prime_100957 : Nat.Prime 100957 := by
  apply certify 100957 2
  · change (2 : ZMod 100957) ^ 100956 = 1
    reduce_mod_char
  · refine .step 2 2 25239 prime_2 ?_ ?_
    · change (2 : ZMod 100957) ^ 50478 ≠ 1
      reduce_mod_char; decide
    refine .step 3 1 8413 prime_3 ?_ ?_
    · change (2 : ZMod 100957) ^ 33652 ≠ 1
      reduce_mod_char; decide
    refine .step 47 1 179 prime_47 ?_ ?_
    · change (2 : ZMod 100957) ^ 2148 ≠ 1
      reduce_mod_char; decide
    refine .step 179 1 1 prime_179 ?_ ?_
    · change (2 : ZMod 100957) ^ 564 ≠ 1
      reduce_mod_char; decide
    exact .one

private theorem prime_21124040767 : Nat.Prime 21124040767 := by
  apply certify 21124040767 5
  · change (5 : ZMod 21124040767) ^ 21124040766 = 1
    reduce_mod_char
  · refine .step 2 1 10562020383 prime_2 ?_ ?_
    · change (5 : ZMod 21124040767) ^ 10562020383 ≠ 1
      reduce_mod_char; decide
    refine .step 3 1 3520673461 prime_3 ?_ ?_
    · change (5 : ZMod 21124040767) ^ 7041346922 ≠ 1
      reduce_mod_char; decide
    refine .step 43 1 81876127 prime_43 ?_ ?_
    · change (5 : ZMod 21124040767) ^ 491256762 ≠ 1
      reduce_mod_char; decide
    refine .step 811 1 100957 prime_811 ?_ ?_
    · change (5 : ZMod 21124040767) ^ 26046906 ≠ 1
      reduce_mod_char; decide
    refine .step 100957 1 1 prime_100957 ?_ ?_
    · change (5 : ZMod 21124040767) ^ 209238 ≠ 1
      reduce_mod_char; decide
    exact .one

private theorem prime_2859372280034828588479 : Nat.Prime 2859372280034828588479 := by
  apply certify 2859372280034828588479 3
  · change (3 : ZMod 2859372280034828588479) ^ 2859372280034828588478 = 1
    reduce_mod_char
  · refine .step 2 1 1429686140017414294239 prime_2 ?_ ?_
    · change (3 : ZMod 2859372280034828588479) ^ 1429686140017414294239 ≠ 1
      reduce_mod_char; decide
    refine .step 3 1 476562046672471431413 prime_3 ?_ ?_
    · change (3 : ZMod 2859372280034828588479) ^ 953124093344942862826 ≠ 1
      reduce_mod_char; decide
    refine .step 7 1 68080292381781633059 prime_7 ?_ ?_
    · change (3 : ZMod 2859372280034828588479) ^ 408481754290689798354 ≠ 1
      reduce_mod_char; decide
    refine .step 37 1 1840007902210314407 prime_37 ?_ ?_
    · change (3 : ZMod 2859372280034828588479) ^ 77280331892833205094 ≠ 1
      reduce_mod_char; decide
    refine .step 87104921 1 21124040767 prime_87104921 ?_ ?_
    · change (3 : ZMod 2859372280034828588479) ^ 32826759351918 ≠ 1
      reduce_mod_char; decide
    refine .step 21124040767 1 1 prime_21124040767 ?_ ?_
    · change (3 : ZMod 2859372280034828588479) ^ 135361047234 ≠ 1
      reduce_mod_char; decide
    exact .one

private theorem prime_1996465194621357947390630423 : Nat.Prime 1996465194621357947390630423 := by
  apply certify 1996465194621357947390630423 5
  · change (5 : ZMod 1996465194621357947390630423) ^ 1996465194621357947390630422 = 1
    reduce_mod_char
  · refine .step 2 1 998232597310678973695315211 prime_2 ?_ ?_
    · change (5 : ZMod 1996465194621357947390630423) ^ 998232597310678973695315211 ≠ 1
      reduce_mod_char; decide
    refine .step 349109 1 2859372280034828588479 prime_349109 ?_ ?_
    · change (5 : ZMod 1996465194621357947390630423) ^ 5718744560069657176958 ≠ 1
      reduce_mod_char; decide
    refine .step 2859372280034828588479 1 1 prime_2859372280034828588479 ?_ ?_
    · change (5 : ZMod 1996465194621357947390630423) ^ 698218 ≠ 1
      reduce_mod_char; decide
    exact .one

private theorem prime_2038394886433165017958293349322538456639383 : Nat.Prime 2038394886433165017958293349322538456639383 := by
  apply certify 2038394886433165017958293349322538456639383 7
  · change (7 : ZMod 2038394886433165017958293349322538456639383) ^ 2038394886433165017958293349322538456639382 = 1
    reduce_mod_char
  · refine .step 2 1 1019197443216582508979146674661269228319691 prime_2 ?_ ?_
    · change (7 : ZMod 2038394886433165017958293349322538456639383) ^ 1019197443216582508979146674661269228319691 ≠ 1
      reduce_mod_char; decide
    refine .step 7 1 145599634745226072711306667808752746902813 prime_7 ?_ ?_
    · change (7 : ZMod 2038394886433165017958293349322538456639383) ^ 291199269490452145422613335617505493805626 ≠ 1
      reduce_mod_char; decide
    refine .step 13 2 861536300267609897700039454489661224277 prime_13 ?_ ?_
    · change (7 : ZMod 2038394886433165017958293349322538456639383) ^ 156799606648705001381407180717118342818414 ≠ 1
      reduce_mod_char; decide
    refine .step 431530838899 1 1996465194621357947390630423 prime_431530838899 ?_ ?_
    · change (7 : ZMod 2038394886433165017958293349322538456639383) ^ 4723636650474132903526231580818 ≠ 1
      reduce_mod_char; decide
    refine .step 1996465194621357947390630423 1 1 prime_1996465194621357947390630423 ?_ ?_
    · change (7 : ZMod 2038394886433165017958293349322538456639383) ^ 1021001964835034 ≠ 1
      reduce_mod_char; decide
    exact .one

private theorem prime_6324230837768818175396044539129114923974370869760424772103861 : Nat.Prime 6324230837768818175396044539129114923974370869760424772103861 := by
  apply certify 6324230837768818175396044539129114923974370869760424772103861 2
  · change (2 : ZMod 6324230837768818175396044539129114923974370869760424772103861) ^ 6324230837768818175396044539129114923974370869760424772103860 = 1
    reduce_mod_char
  · refine .step 2 2 1581057709442204543849011134782278730993592717440106193025965 prime_2 ?_ ?_
    · change (2 : ZMod 6324230837768818175396044539129114923974370869760424772103861) ^ 3162115418884409087698022269564557461987185434880212386051930 ≠ 1
      reduce_mod_char; decide
    refine .step 5 1 316211541888440908769802226956455746198718543488021238605193 prime_5 ?_ ?_
    · change (2 : ZMod 6324230837768818175396044539129114923974370869760424772103861) ^ 1264846167553763635079208907825822984794874173952084954420772 ≠ 1
      reduce_mod_char; decide
    refine .step 647 1 488734995190789658067700505342280906025840098126771620719 prime_647 ?_ ?_
    · change (2 : ZMod 6324230837768818175396044539129114923974370869760424772103861) ^ 9774699903815793161354010106845618120516801962535432414380 ≠ 1
      reduce_mod_char; decide
    refine .step 239764629730793 1 2038394886433165017958293349322538456639383 prime_239764629730793 ?_ ?_
    · change (2 : ZMod 6324230837768818175396044539129114923974370869760424772103861) ^ 26376829830445155332380315940233647628913616020 ≠ 1
      reduce_mod_char; decide
    refine .step 2038394886433165017958293349322538456639383 1 1 prime_2038394886433165017958293349322538456639383 ?_ ?_
    · change (2 : ZMod 6324230837768818175396044539129114923974370869760424772103861) ^ 3102554308716461420 ≠ 1
      reduce_mod_char; decide
    exact .one

private theorem prime_9617164646824619166095779583336927625023559635819942655277338272555619476217081914292673686176262571 : Nat.Prime 9617164646824619166095779583336927625023559635819942655277338272555619476217081914292673686176262571 := by
  apply certify 9617164646824619166095779583336927625023559635819942655277338272555619476217081914292673686176262571 2
  · change (2 : ZMod 9617164646824619166095779583336927625023559635819942655277338272555619476217081914292673686176262571) ^ 9617164646824619166095779583336927625023559635819942655277338272555619476217081914292673686176262570 = 1
    reduce_mod_char
  · refine .step 2 1 4808582323412309583047889791668463812511779817909971327638669136277809738108540957146336843088131285 prime_2 ?_ ?_
    · change (2 : ZMod 9617164646824619166095779583336927625023559635819942655277338272555619476217081914292673686176262571) ^ 4808582323412309583047889791668463812511779817909971327638669136277809738108540957146336843088131285 ≠ 1
      reduce_mod_char; decide
    refine .step 3 1 1602860774470769861015963263889487937503926605969990442546223045425936579369513652382112281029377095 prime_3 ?_ ?_
    · change (2 : ZMod 9617164646824619166095779583336927625023559635819942655277338272555619476217081914292673686176262571) ^ 3205721548941539722031926527778975875007853211939980885092446090851873158739027304764224562058754190 ≠ 1
      reduce_mod_char; decide
    refine .step 5 1 320572154894153972203192652777897587500785321193998088509244609085187315873902730476422456205875419 prime_5 ?_ ?_
    · change (2 : ZMod 9617164646824619166095779583336927625023559635819942655277338272555619476217081914292673686176262571) ^ 1923432929364923833219155916667385525004711927163988531055467654511123895243416382858534737235252514 ≠ 1
      reduce_mod_char; decide
    refine .step 7517 1 42646289064008776400584362482093599507886832671810308435445604507807278950898327853721226048407 prime_7517 ?_ ?_
    · change (2 : ZMod 9617164646824619166095779583336927625023559635819942655277338272555619476217081914292673686176262571) ^ 1279388671920263292017530874462807985236604980154309253063368135234218368526949835611636781452210 ≠ 1
      reduce_mod_char; decide
    refine .step 2470437632921 1 17262645490703842995719927198322222836926111656236849131697272678816645719598638767 prime_2470437632921 ?_ ?_
    · change (2 : ZMod 9617164646824619166095779583336927625023559635819942655277338272555619476217081914292673686176262571) ^ 3892899184608623633964800782493644471955207439597971847689051961799941776226689028346170 ≠ 1
      reduce_mod_char; decide
    refine .step 2729603952406342859347 1 6324230837768818175396044539129114923974370869760424772103861 prime_2729603952406342859347 ?_ ?_
    · change (2 : ZMod 9617164646824619166095779583336927625023559635819942655277338272555619476217081914292673686176262571) ^ 3523282063812369017994542470115500016712973700180284115354647953604504247795310 ≠ 1
      reduce_mod_char; decide
    refine .step 6324230837768818175396044539129114923974370869760424772103861 1 1 prime_6324230837768818175396044539129114923974370869760424772103861 ?_ ?_
    · change (2 : ZMod 9617164646824619166095779583336927625023559635819942655277338272555619476217081914292673686176262571) ^ 1520685264900536820076749234241660994370 ≠ 1
      reduce_mod_char; decide
    exact .one

theorem n_prime : Nat.Prime 39402006196394479212279040100143613805079739270465446667942462513849007955785000846138999125476516087759635756835549 := by
  apply certify 39402006196394479212279040100143613805079739270465446667942462513849007955785000846138999125476516087759635756835549 6
  · change (6 : ZMod 39402006196394479212279040100143613805079739270465446667942462513849007955785000846138999125476516087759635756835549) ^ 39402006196394479212279040100143613805079739270465446667942462513849007955785000846138999125476516087759635756835548 = 1
    reduce_mod_char
  · refine .step 2 2 9850501549098619803069760025035903451269934817616361666985615628462251988946250211534749781369129021939908939208887 prime_2 ?_ ?_
    · change (6 : ZMod 39402006196394479212279040100143613805079739270465446667942462513849007955785000846138999125476516087759635756835549) ^ 19701003098197239606139520050071806902539869635232723333971231256924503977892500423069499562738258043879817878417774 ≠ 1
      reduce_mod_char; decide
    refine .step 3 1 3283500516366206601023253341678634483756644939205453888995205209487417329648750070511583260456376340646636313069629 prime_3 ?_ ?_
    · change (6 : ZMod 39402006196394479212279040100143613805079739270465446667942462513849007955785000846138999125476516087759635756835549) ^ 13134002065464826404093013366714537935026579756821815555980820837949669318595000282046333041825505362586545252278516 ≠ 1
      reduce_mod_char; decide
    refine .step 7 1 469071502338029514431893334525519211965234991315064841285029315641059618521250010073083322922339477235233759009947 prime_7 ?_ ?_
    · change (6 : ZMod 39402006196394479212279040100143613805079739270465446667942462513849007955785000846138999125476516087759635756835549) ^ 5628858028056354173182720014306230543582819895780778095420351787692715422255000120876999875068073726822805108119364 ≠ 1
      reduce_mod_char; decide
    refine .step 1571 1 298581478254633682006297475827828906406896875439251967718032664316396956410725658862560994858268285954954652457 prime_1571 ?_ ?_
    · change (6 : ZMod 39402006196394479212279040100143613805079739270465446667942462513849007955785000846138999125476516087759635756835549) ^ 25080844173389229288528987969537628138179337536897165288314743802577344338500955344455123568094536020216190806388 ≠ 1
      reduce_mod_char; decide
    refine .step 15937 1 18735111893997219175898693344282418673959771314504107907261885192721149301043211323496328973976801528201961 prime_15937 ?_ ?_
    · change (6 : ZMod 39402006196394479212279040100143613805079739270465446667942462513849007955785000846138999125476516087759635756835549) ^ 2472360305979449031328295168484885097890427261747220095873907417572253746362866339093869556721874636867643581404 ≠ 1
      reduce_mod_char; decide
    refine .step 1948091 1 9617164646824619166095779583336927625023559635819942655277338272555619476217081914292673686176262571 prime_1948091 ?_ ?_
    · change (6 : ZMod 39402006196394479212279040100143613805079739270465446667942462513849007955785000846138999125476516087759635756835549) ^ 20225957717783450163405631513180654191759902012003261997484954508721105921532926770946017986570707470934179028 ≠ 1
      reduce_mod_char; decide
    refine .step 9617164646824619166095779583336927625023559635819942655277338272555619476217081914292673686176262571 1 1 prime_9617164646824619166095779583336927625023559635819942655277338272555619476217081914292673686176262571 ?_ ?_
    · change (6 : ZMod 39402006196394479212279040100143613805079739270465446667942462513849007955785000846138999125476516087759635756835549) ^ 4097050185098388 ≠ 1
      reduce_mod_char; decide
    exact .one

end K384
