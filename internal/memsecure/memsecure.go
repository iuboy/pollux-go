// Package memsecure provides secure memory operations for cryptographic material.
//
//nolint:gosec // G103: unsafe operations are intentional for secure memory clearing
package memsecure

import (
	"crypto/subtle"
	"math/big"
	"runtime"
	"unsafe"
)

// ZeroBytes securely zeroes a byte slice, attempting to prevent compiler optimizations.
//
// Note: In Go, no zeroing is fully guaranteed against all compiler optimizations.
// This implementation uses multiple defense layers:
//  1. crypto/subtle XOR (recognized by crypto-aware compiler optimizations)
//  2. unsafe pointer write (harder for compiler to prove is dead)
//  3. runtime.KeepAlive (prevents premature GC)
//
// For a scalar held in a big.Int (e.g., *ecdsa.PrivateKey.D), use [ZeroInt] —
// SetInt64(0) does not erase the limbs.
func ZeroBytes(data []byte) {
	if len(data) == 0 {
		return
	}

	// Layer 1: subtle.XORBytes is recognized by the Go compiler as security-sensitive.
	// XOR data with itself so values self-cancel to zero — the compiler will
	// not optimize this away.
	subtle.XORBytes(data, data, data)

	// Layer 2: unsafe pointer write as additional guarantee.
	for i := range data {
		*(*byte)(unsafe.Pointer(&data[i])) = 0 // #nosec G103 -- intentional direct write to defeat dead-store elimination
	}

	// Layer 3: prevent GC from collecting data before zeroing completes.
	runtime.KeepAlive(data)
}

// ZeroInt zeroes the limbs backing a big.Int and sets it to zero. Use it for
// scalars held in a big.Int — the D of an *ecdsa.PrivateKey or *sm2.PrivateKey.
//
// SetInt64(0) erases nothing. math/big represents zero by truncating the limb
// slice to length 0 (nat.setWord: `return z[:0]`); the Int keeps pointing at
// the backing array, so the old words stay reachable and readable — through a
// heap dump, or through any copy of the slice header — until the array is
// collected. Bits() exposes that same array, so every word of its capacity is
// overwritten here, not only the significant length: words beyond the length
// are stale higher limbs of earlier, larger values.
//
// The Int is truncated afterwards. Truncating first would leave it holding an
// all-zero limb slice of nonzero length, which is not a normalized Int and
// reports Sign() == 1.
//
// Aliases are zeroed with it: two Ints sharing a backing array (a struct copy)
// lose their value together. x must own its backing array, as every key scalar
// does.
func ZeroInt(x *big.Int) {
	if x == nil {
		return
	}
	if words := x.Bits(); cap(words) > 0 {
		all := words[:cap(words)]
		view := unsafe.Slice((*byte)(unsafe.Pointer(&all[0])), len(all)*int(unsafe.Sizeof(all[0]))) // #nosec G103 -- view the limbs as bytes for ZeroBytes
		ZeroBytes(view)
	}
	x.SetInt64(0)
}

// SliceFromBytes has been removed: it provided no real security benefit
// (just unsafe.Slice aliasing) and could cause unexpected aliasing bugs.
// Callers should pass the original slice directly.

// ZeroUint32 securely zeroes a uint32 slice using the same multi-layer
// defense as ZeroBytes: XOR + direct write + KeepAlive.
func ZeroUint32(data []uint32) {
	if len(data) == 0 {
		return
	}

	// Layer 1: XOR-based zeroing (consistent with ZeroBytes pattern).
	// Guard len*4 against integer overflow on 32-bit builds (where int is 32
	// bits wide); on such targets an attacker-controlled slice length near
	// MaxInt32/4 would wrap byteLen and yield an out-of-bounds view.
	// When the guard trips we skip XOR but still run the direct-write layer
	// below — silently returning without zeroing would leak key material.
	//
	// The bound is (1<<31-1)/4 (MaxInt32/4), NOT (1<<32-1)/4: byteLen has type
	// int, whose max on 32-bit is 2^31-1, so a length that passes the old
	// (1<<32-1)/4 check made len(data)*4 overflow to a negative int and panic
	// in unsafe.Slice.
	if uint64(len(data)) <= (1<<31-1)/4 {
		byteLen := len(data) * 4
		view := unsafe.Slice((*byte)(unsafe.Pointer(&data[0])), byteLen) // #nosec G103 -- view uint32/64 key words as bytes for XOR zeroing
		// XOR with itself so values self-cancel to zero.
		subtle.XORBytes(view, view, view)
	}

	// Layer 2: direct write (always runs, even when the XOR layer was skipped
	// due to the overflow guard).
	for i := range data {
		*(*uint32)(unsafe.Pointer(&data[i])) = 0 // #nosec G103 -- intentional direct write to defeat dead-store elimination
	}

	runtime.KeepAlive(data)
}

// ZeroUint64 securely zeroes a uint64 slice using the same multi-layer
// defense as ZeroBytes: XOR + direct write + KeepAlive.
func ZeroUint64(data []uint64) {
	if len(data) == 0 {
		return
	}

	// Layer 1: XOR-based zeroing (consistent with ZeroBytes pattern).
	// Guard len*8 against integer overflow on 32-bit builds (see ZeroUint32).
	// When the guard trips we skip XOR but still run the direct-write layer.
	// The bound is (1<<31-1)/8 (MaxInt32/8) since byteLen has type int (see
	// ZeroUint32 for details).
	if uint64(len(data)) <= (1<<31-1)/8 {
		byteLen := len(data) * 8
		view := unsafe.Slice((*byte)(unsafe.Pointer(&data[0])), byteLen) // #nosec G103 -- view uint32/64 key words as bytes for XOR zeroing
		// XOR with itself so values self-cancel to zero.
		subtle.XORBytes(view, view, view)
	}

	// Layer 2: direct write (always runs, even when the XOR layer was skipped
	// due to the overflow guard).
	for i := range data {
		*(*uint64)(unsafe.Pointer(&data[i])) = 0 // #nosec G103 -- intentional direct write to defeat dead-store elimination
	}

	runtime.KeepAlive(data)
}
