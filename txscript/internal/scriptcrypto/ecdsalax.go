// Copyright (c) 2026 The btcsuite developers
// Use of this source code is governed by an ISC
// license that can be found in the LICENSE file.

package scriptcrypto

// This file is the ECDSA signature handling of the spend path in plain Go over
// byte slices: Bitcoin Core's lax DER parser, the range checks and S
// normalisation Core applies before verifying.  Only the final ECDSAVerifyRS
// call (scriptcrypto.go) reaches the curve library.

// laxSignature is the result of parseDERLax: the two 32-byte big-endian
// values r and s that libsecp256k1's compact form would hold, and whether the
// encoding parsed at all.
type laxSignature struct {
	r      [32]byte
	s      [32]byte
	parsed bool
}

// parseDERLax is Bitcoin Core v28.0's ecdsa_signature_parse_der_lax
// (src/pubkey.cpp lines 43-183), ported clause by clause.  It returns
// parsed == false exactly where Core returns 0.  When Core returns 1 it
// returns the r and s Core's secp256k1_ecdsa_signature holds: the stripped
// integer values, or r = s = 0 ("correctly-parsed but invalid") when either
// integer is longer than 32 bytes after stripping leading zero bytes or is
// >= n (secp256k1_ecdsa_signature_parse_compact overflow).
//
// Accepted format violations (Core's comment, lines 33-42): negative
// integers, excessive padding, garbage after s, overly long length
// descriptors; the sequence length's value is ignored.
func parseDERLax(input []byte) laxSignature {
	var result laxSignature
	inputlen := len(input)
	pos := 0

	// Sequence tag byte (lines 53-57).
	if pos == inputlen || input[pos] != 0x30 {
		return result
	}
	pos++

	// Sequence length bytes (lines 59-70): short or long form; the value
	// is skipped, not checked.
	if pos == inputlen {
		return result
	}
	lenbyte := int(input[pos])
	pos++
	if lenbyte&0x80 != 0 {
		lenbyte -= 0x80
		if lenbyte > inputlen-pos {
			return result
		}
		pos += lenbyte
	}

	// Integer tag byte for R (lines 72-76).
	if pos == inputlen || input[pos] != 0x02 {
		return result
	}
	pos++

	// Integer length for R (lines 78-109).
	if pos == inputlen {
		return result
	}
	lenbyte = int(input[pos])
	pos++
	rlen := 0
	if lenbyte&0x80 != 0 {
		lenbyte -= 0x80
		if lenbyte > inputlen-pos {
			return result
		}
		for lenbyte > 0 && input[pos] == 0 {
			pos++
			lenbyte--
		}
		// static_assert(sizeof(size_t) >= 4); if (lenbyte >= 4) fail.
		if lenbyte >= 4 {
			return result
		}
		for lenbyte > 0 {
			rlen = (rlen << 8) + int(input[pos])
			pos++
			lenbyte--
		}
	} else {
		rlen = lenbyte
	}
	if rlen > inputlen-pos {
		return result
	}
	rpos := pos
	pos += rlen

	// Integer tag byte for S (lines 111-115).
	if pos == inputlen || input[pos] != 0x02 {
		return result
	}
	pos++

	// Integer length for S (lines 117-147).
	if pos == inputlen {
		return result
	}
	lenbyte = int(input[pos])
	pos++
	slen := 0
	if lenbyte&0x80 != 0 {
		lenbyte -= 0x80
		if lenbyte > inputlen-pos {
			return result
		}
		for lenbyte > 0 && input[pos] == 0 {
			pos++
			lenbyte--
		}
		if lenbyte >= 4 {
			return result
		}
		for lenbyte > 0 {
			slen = (slen << 8) + int(input[pos])
			pos++
			lenbyte--
		}
	} else {
		slen = lenbyte
	}
	if slen > inputlen-pos {
		return result
	}
	spos := pos
	// Anything after s is ignored.

	// From here on Core returns 1.
	result.parsed = true

	// Ignore leading zeroes in R; copy R (lines 149-159).
	for rlen > 0 && input[rpos] == 0 {
		rlen--
		rpos++
	}
	overflow := false
	if rlen > 32 {
		overflow = true
	} else {
		for i := 0; i < rlen; i++ {
			result.r[32-rlen+i] = input[rpos+i]
		}
	}

	// Ignore leading zeroes in S; copy S (lines 161-171).
	for slen > 0 && input[spos] == 0 {
		slen--
		spos++
	}
	if slen > 32 {
		overflow = true
	} else {
		for i := 0; i < slen; i++ {
			result.s[32-slen+i] = input[spos+i]
		}
	}

	// secp256k1_ecdsa_signature_parse_compact overflows when r or s >= n
	// (lines 173-175); on any overflow the signature is all zero
	// (lines 176-181).
	if !overflow {
		overflow = !ScalarBelowOrder(result.r[:]) ||
			!ScalarBelowOrder(result.s[:])
	}
	if overflow {
		result.r = [32]byte{}
		result.s = [32]byte{}
	}
	return result
}

// ScalarInRange reports whether b, a 32-byte big-endian integer, satisfies
// 1 <= int(b) <= n-1.  It returns false for any other length.
func ScalarInRange(b []byte) bool {
	if !ScalarBelowOrder(b) {
		return false
	}
	for i := 0; i < len(b); i++ {
		if b[i] != 0 {
			return true
		}
	}
	return false
}

// halfOrder is floor(n/2) as 32 big-endian bytes.
var halfOrder = [32]byte{
	0x7f, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
	0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
	0x5d, 0x57, 0x6e, 0x73, 0x57, 0xa4, 0x50, 0x1d,
	0xdf, 0xe9, 0x2f, 0x46, 0x68, 0x1b, 0x20, 0xa0,
}

// normalizeS is secp256k1_ecdsa_signature_normalize on s: it returns n - s
// when int(s) > floor(n/2) and s otherwise.  Precondition: int(s) < n.
func normalizeS(s [32]byte) [32]byte {
	high := false
	for i := 0; i < 32; i++ {
		if s[i] != halfOrder[i] {
			high = s[i] > halfOrder[i]
			break
		}
	}
	if !high {
		return s
	}

	// n - s, big-endian byte subtraction with borrow; no final borrow
	// since s < n.
	var out [32]byte
	borrow := 0
	for i := 31; i >= 0; i-- {
		d := int(groupOrder[i]) - int(s[i]) - borrow
		borrow = 0
		if d < 0 {
			d += 256
			borrow = 1
		}
		out[i] = byte(d)
	}
	return out
}

// ECDSASignatureParses reports whether sig (the signature without its
// sighash type byte) is accepted on the spend path: parseDERLax parses it and
// both values satisfy ScalarInRange.  This is the same parser for the
// pre-BIP66 path and, behind the engine's own strict encoding check, for the
// DERSIG path, as in Bitcoin Core.
//
// A structurally parseable signature with r or s out of range is reported as
// not parsing.  Core instead parses it to the zero signature and then fails
// verification; both make the check fail, and the engine treats a parse
// failure as a failed check (it differs only in which policy-only errors,
// NULLFAIL and CONST_SCRIPTCODE, can be raised, exactly as btcd did before).
func ECDSASignatureParses(sig []byte) bool {
	p := parseDERLax(sig)
	return p.parsed && ScalarInRange(p.r[:]) && ScalarInRange(p.s[:])
}

// ECDSAVerify reports whether sig (without sighash type byte) is a valid ECDSA
// signature of the 32-byte digest hash under pubKey, as Bitcoin Core's
// CPubKey::Verify decides it (src/pubkey.cpp lines 279-293): parse with
// parseDERLax, normalise s to the lower half, verify.  It returns true exactly
// when ECDSASignatureParses(sig) and ECDSAVerifyRS(pubKey, hash, r,
// normalizeS(s)) hold for the parsed (r, s).
func ECDSAVerify(pubKey, sig, hash []byte) bool {
	p := parseDERLax(sig)
	if !p.parsed || !ScalarInRange(p.r[:]) || !ScalarInRange(p.s[:]) {
		return false
	}
	return ECDSAVerifyRS(pubKey, hash, p.r, normalizeS(p.s))
}
