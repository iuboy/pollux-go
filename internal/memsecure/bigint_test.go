package memsecure

import (
	"bytes"
	"math/big"
	"testing"
)

// TestZeroInt：ZeroInt 必须擦掉 big.Int 底层数组里的每一个字（含容量里超出
// 长度的部分），并把 Int 归零为规范形式。
func TestZeroInt(t *testing.T) {
	var nilInt *big.Int
	ZeroInt(nilInt) // 不 panic
	ZeroInt(new(big.Int))

	// 一个 256 位标量，4 个字（容量通常大于长度）。
	scalar := bytes.Repeat([]byte{0xA5}, 32)
	for i := range scalar {
		scalar[i] = byte(0x10 + i)
	}
	x := new(big.Int).SetBytes(scalar)
	if len(x.Bits()) < 2 {
		t.Fatalf("test scalar spans only %d limb(s); need several", len(x.Bits()))
	}

	// 堆转储或结构体副本的视角：一个共享同一底层数组的切片头。
	twin := *x
	backing := twin.Bits()[:cap(twin.Bits())]
	before := len(x.Bits())

	ZeroInt(x)

	if x.Sign() != 0 {
		t.Fatalf("Int is %s after ZeroInt, want 0", x)
	}
	if len(x.Bits()) != 0 {
		t.Errorf("Int still has %d limbs after ZeroInt (not truncated)", len(x.Bits()))
	}
	for i, w := range backing {
		if w != 0 {
			t.Errorf("backing limb %d of %d survived ZeroInt: %#x", i, len(backing), w)
		}
	}

	// 归零之后仍是规范的 Int：后续运算正确，Sign 报 0 而不是 1。
	if got := new(big.Int).Add(x, big.NewInt(7)).Int64(); got != 7 {
		t.Errorf("0 + 7 = %d after ZeroInt", got)
	}
	if x.Cmp(big.NewInt(0)) != 0 {
		t.Errorf("ZeroInt result is not equal to 0")
	}
	_ = before
}

// TestZeroInt_Controls：两个对照，说明 ZeroInt 存在的理由。
func TestZeroInt_Controls(t *testing.T) {
	scalar := bytes.Repeat([]byte{0x5C}, 32)

	// 对照 1：SetInt64(0)——本库此前各处的写法——只截断长度，字原样留在数组里。
	x := new(big.Int).SetBytes(scalar)
	twin := *x
	backing := twin.Bits()
	x.SetInt64(0)
	survived := 0
	for _, w := range backing {
		if w != 0 {
			survived++
		}
	}
	if survived != len(backing) {
		t.Fatalf("SetInt64(0) unexpectedly erased limbs on this toolchain (%d of %d survive) — revisit ZeroInt's premise", survived, len(backing))
	}
	t.Logf("SetInt64(0): %d of %d limbs still hold the scalar", survived, len(backing))

	// 对照 2：ZeroBytes(D.Bytes()) 擦的是副本，同样擦不到本体。
	y := new(big.Int).SetBytes(scalar)
	twinY := *y
	ZeroBytes(y.Bytes())
	for i, w := range twinY.Bits() {
		if w == 0 {
			t.Fatalf("ZeroBytes(D.Bytes()) reached the backing array at limb %d", i)
		}
	}

	// ZeroInt 才擦得到。
	ZeroInt(y)
	for i, w := range twinY.Bits() {
		if w != 0 {
			t.Errorf("limb %d survived ZeroInt", i)
		}
	}
}
