# A 384-bit analogue of Bitcoin’s secp256k1

For an experimental curve with the same equation as Bitcoin’s, the preferred candidate here is **y² = x³ + 7 over the prime field p = 2³⁸⁴ − 464,289**. The full group has 384-bit prime order n and cofactor one. The case for this prime is its reproducible selection rule, small field-reduction constant and compatibility with the GLV optimization in libsecp256k1. “K384” below is a working name. SEC 2 specifies secp384r1 (NIST P-384) at this width.

Build the [Lean project](lean/README.md) with `lake build` from `docs/k384/lean`. For an independent point count, run `gp -fq verify.gp` from `docs/k384`. These files are a standalone experiment under the documentation tree.

## Two candidates

| | Original Lean candidate | Preferred implementation candidate |
|---|---:|---:|
| Field prime | 2³⁸⁴ − 2¹⁹² − 7,036,553 | 2³⁸⁴ − 464,289 |
| Main group | 384-bit prime order | 384-bit prime order |
| Main cofactor | 1 | 1 |
| Quadratic twist cofactor | 160,329 = 3 × 13 × 4,111 | 9 |
| Largest prime factor of twist order | 367 bits | 381 bits |

The original choice made a short Lean proof possible. Its point G has prime order n > p. Every x gives at most two points, so the full group has at most 2p+1 < 2n elements. Lagrange then gives exactly n. Lean 4.26 and mathlib checked primality, generator order, group cardinality and cofactor for that first candidate. The second candidate has n < p. Its parameters and twist were checked independently in PARI/GP. The Lean project also proves field reduction, the lattice identities, scalar reconstruction and both signed-component bounds for the preferred candidate.

For the second candidate, search p = 2³⁸⁴ − c in increasing order of positive c. Require p ≡ 7 (mod 12), p prime, a 384-bit prime group order, and a quadratic twist whose order is a prime times a cofactor ≤ 9. The first success is c = 464,289. Before it, c = 170,937 and 308,133 pass the main-group tests and fail the twist cutoff. The cutoff is a design choice. The twist matters especially for single-coordinate ECDH. A BIP340-style verifier already checks that an x-coordinate lifts to a point on the intended curve.

## Preferred parameters

Choose G = (1, y), where y is the smaller of the two square roots of 8 modulo p. The following hexadecimal integers have distinct roles. β is a field element modulo p. λ is a scalar modulo n.

```text
n      = 0xffffffffffffffffffffffffffffffffffffffffffffffffb9507b9c95e5c43bdca695014908513bac3f5f316d7b5103
beta   = 0x114bc6c1ab890315fab6e837fe1ec8a83f710d4d0a65dfb956f78f76e045481fc8fa88ce1d17ada6c968b2e31433f4e7
lambda = 0x1b6be8e4d61f4a7aa9344b2feb94c649a703326b78a7d6a79548a9be408d99259c8ad2e47e3db7e2018eedfd8bb9ffc7
```

## Which libsecp256k1 optimizations carry over?

| Operation | Consequence for K384 |
|---|---|
| Field multiplication and squaring | For a 768-bit product L + 2³⁸⁴H, the first modular reduction gives L + 464,289H. The multiplier fits in 19 bits. A backend must handle the remaining carry and canonical reduction. Bitcoin’s 5×52 and 10×26 limb schedules and overflow bounds need replacing. |
| Scalar arithmetic | This is arithmetic modulo n. The 19-bit field shortcut only applies modulo p. The complement 2³⁸⁴ − n has 191 bits. Scalar multiplication, reduction, parsing and inversion need their own width-specific bounds. |
| Arbitrary-point multiplication | The map φ(x,y) = (βx,y) is cheap because β³ = 1 modulo p. With the matched λ above, φ(G) = [λ]G. Since G generates the entire group, this holds for every point. Express [k]P as [k₁]P + [k₂]φ(P), with both signed components below 2¹⁹² in magnitude. Interleaving those two products gives roughly 192 doubling rounds. |
| Signature verification | The joint multiplication aP + bG, signed windows, mixed Jacobian-affine addition, precomputed generator multiples, and the a = 0 doubling formulas all apply. Regenerate tables and tune windows for 48-byte coordinates and the target CPU cache. |
| Signing and key generation | A fixed-generator comb with constant-time table selection and blinding still applies. This is a separate path from the variable-time verification multiplication. Table contents, scalar recoding, blinding offsets and iteration counts must be derived for the new parameters. |
| X-only keys and inversion | Both candidates have p ≡ 3 (mod 4), so square roots can use exponent (p+1)/4 followed by a square check. Re-derive the addition chain. The safegcd inversion approach also transfers, with new bounds for 384-bit field elements and scalars. |

Both custom curves admit GLV. What distinguishes the preferred candidate is its field reduction and its quadratic twist. Timing, memory traffic and constant-time behavior still need to be measured or verified in an implementation.

## GLV split and bound

A basis of the kernel lattice {(u,v) : u + λv ≡ 0 mod n} is

```text
A = (4455985839122158548304480817625371162995140355045618113817,
    -2722779631016413538474346945007139991056261296121139086270)
B = (2722779631016413538474346945007139991056261296121139086270,
     7178765470138572086778827762632511154051401651166757200087)
```

The determinant is n. For integer k, round k·Bᵧ/n and −k·Aᵧ/n to nearest integers u and v. Set (k₁,k₂) = (k,0) − uA − vB. Each rounding error is at most one half. Therefore |kᵢ| ≤ (|Aᵢ| + |Bᵢ|)/2 < 2¹⁹² in each coordinate. This bound is for exact rational rounding. A constant-time implementation using precomputed reciprocals, like libsecp256k1’s split, needs a separate approximation-error bound.

## Reproduce the arithmetic in PARI/GP

[verify.gp](verify.gp) checks the two field primes and group orders, counts the quadratic twists directly, and checks the GLV eigenvalue on the preferred generator. It also verifies both basis vectors, their determinant, and the inequalities used in the universal split bound. It exits with status 1 if a check fails.

These checks establish the stated arithmetic. The curve has not undergone a full cryptographic assessment or a constant-time implementation audit. Both custom curves remain susceptible to Shor’s algorithm.

## Sources

- [SEC 2 curve parameters](https://www.secg.org/sec2-v2.pdf)
- [libsecp256k1 implementation overview](https://github.com/bitcoin-core/secp256k1#implementation-details), [scalar split and error bounds](https://github.com/bitcoin-core/secp256k1/blob/master/src/scalar_impl.h), [joint multiplication](https://github.com/bitcoin-core/secp256k1/blob/master/src/ecmult_impl.h), [fixed-generator multiplication](https://github.com/bitcoin-core/secp256k1/blob/master/src/ecmult_gen_impl.h)
- [BIP340 point decoding](https://bips.dev/340/), [SafeCurves on twists](https://safecurves.cr.yp.to/twist.html)
