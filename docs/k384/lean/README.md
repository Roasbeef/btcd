# Lean proofs for two 384-bit curve candidates

The original curve is **y² = x³ + 7 over 𝔽ₚ**, with **p = 2³⁸⁴ − 2¹⁹² − 7,036,553**.
The generator has x-coordinate 1. Its y-coordinate is the smaller of the
two square roots of 8 in the field. Both the field modulus and the group
order are 384-bit primes. The cofactor is one.

| Parameter | Hexadecimal value |
| --- | --- |
| p | `FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF94A177` |
| n | `FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF1232A9EB53D369B8824641EC31FA9028AB47EA7B46F762DD` |
| Gx | `1` |
| Gy | `5054EC3878C6B077F6812FE062C7497DA471E352F1C0956B68CCC1A984B9386092D2367B42DD3C5EF8317349DD94DDF5` |

The [preferred candidate](../README.md) uses p = 2³⁸⁴ − 464,289. Its
[field reduction and GLV proofs](K384/Preferred.lean) cover every integer scalar.
The full group cardinality proof in this project applies to the original candidate.

## Run the proofs

With elan and Git installed, run the following from this directory. The
toolchain and Lake manifest pin Lean and mathlib to v4.26.0.

```sh
lake exe cache get Mathlib.AlgebraicGeometry.EllipticCurve.Affine.Point Mathlib.NumberTheory.LucasPrimality Mathlib.Tactic.ReduceModChar Mathlib.Tactic.NormNum.Prime Mathlib.Tactic.LinearCombination Mathlib.Tactic.Linarith
lake build
lake env lean Audit.lean
```

## Read the proofs

Start with `K384/Parameters.lean` for the curve and generator and `K384.lean`
for the final theorems. The group in every statement is mathlib's group of
nonsingular affine points with the point at infinity.

1. **Primality.** In `K384/Primes.lean`, each Lucas–Pratt certificate gives a
   witness of multiplicative order m−1 modulo its candidate m. Lean checks
   the complete factorization of m−1 and recursively proves each factor prime.
2. **Generator order.** In `K384/Multiple.lean`, an addition chain starts from
   G and ends at nG = 0. Each doubling or addition supplies a slope. The
   lemmas in `K384/Additions.lean` check its cross-multiplied defining
   equation and identify the result with mathlib's group operation. Since
   n is prime and G is finite and nonzero, G has order n.
3. **Full group order.** In `K384/Group.lean`, each affine point is encoded
   injectively by its x-coordinate and a bit distinguishing y from −y.
   The point at infinity gets a separate code. Thus the group size is at most
   2p+1. Lagrange's theorem makes it a positive multiple of n. The verified
   inequality 2p+1 < 2n leaves exactly one possibility.

## Parameter selection

We searched p = 2³⁸⁴ − 2¹⁹² − c, with c ≡ 5 modulo 12 so that p ≡ 7 modulo
12. The search retained candidates whose group order n satisfies p < n < 2³⁸⁴.
This makes the cardinality argument above possible and keeps both encodings
at 48 bytes. Among those candidates we chose one for which we could factor
the predecessors needed for both primality certificates. The small
correction c and the location of the middle term are design choices.

The following PARI/GP computation independently reproduces the chosen group
order and checks the generator. Lean consumes only the bundled proof terms.

```gp
p = 2^384 - 2^192 - 7036553;
E = ellinit([0,7],p);
n = ellcard(E);
r = lift(sqrt(Mod(8,p)));
G = [1,min(r,p-r)];
print([isprime(p),isprime(n),ellisoncurve(E,G),ellorder(E,G)==n]);
print(n);
print(G);
```

This project establishes the algebraic domain parameters. A cryptographic
security assessment of the curve, its twists, and any protocol using it is
outside the scope of the proofs.
