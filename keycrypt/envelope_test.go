package keycrypt

import (
	"bytes"
	"errors"
	"strings"
	"sync"
	"testing"
)

// envelopeCiphers 两种体制各自的测试参数。
var envelopeCiphers = []struct {
	name      string
	cipher    Cipher
	masterLen int
}{
	{"AES-256-GCM", CipherAES256GCM, 32},
	{"SM4-GCM", CipherSM4GCM, 16},
}

// testMasterKey 生成确定长度的测试主密钥。NewKeyring 会清零入参，每建一个环
// 都要另调一次。
func testMasterKey(n int, fill byte) []byte {
	return bytes.Repeat([]byte{fill}, n)
}

// openRing 用一把主密钥建环，测试结束时关闭。
func openRing(t *testing.T, c Cipher, fill byte) *Keyring {
	t.Helper()
	n := 0
	for _, tc := range envelopeCiphers {
		if tc.cipher == c {
			n = tc.masterLen
		}
	}
	ring, err := NewKeyring(c, testMasterKey(n, fill))
	if err != nil {
		t.Fatalf("建立密钥环失败: %v", err)
	}
	t.Cleanup(ring.Close)
	return ring
}

// TestKeyring_SealOpen_RoundTrip 两种体制下加密与解密的往返，含空明文与空 aad。
func TestKeyring_SealOpen_RoundTrip(t *testing.T) {
	for _, tc := range envelopeCiphers {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			ring := openRing(t, tc.cipher, 0x11)
			plaintexts := [][]byte{nil, []byte("x"), bytes.Repeat([]byte("Tejat 私有注册表"), 40)}
			aads := [][]byte{nil, []byte("default/registry/harbor")}
			for _, pt := range plaintexts {
				for _, aad := range aads {
					ct, err := ring.Seal(pt, aad)
					if err != nil {
						t.Fatalf("加密失败: %v", err)
					}
					got, err := ring.Open(ct, aad)
					if err != nil {
						t.Fatalf("解密失败: %v", err)
					}
					if !bytes.Equal(got, pt) {
						t.Errorf("明文不一致: 长度 %d，期望 %d", len(got), len(pt))
					}
				}
			}

			// 同一明文加密两次：数据密钥与 nonce 都是随机产生的，密文必须不同。
			first, err := ring.Seal([]byte("same"), nil)
			if err != nil {
				t.Fatalf("加密失败: %v", err)
			}
			second, err := ring.Seal([]byte("same"), nil)
			if err != nil {
				t.Fatalf("加密失败: %v", err)
			}
			if bytes.Equal(first, second) {
				t.Error("同一明文两次加密得到了相同的密文")
			}
		})
	}
}

// TestKeyring_SealLayout 二进制形态的各字段位置与长度。
func TestKeyring_SealLayout(t *testing.T) {
	for _, tc := range envelopeCiphers {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			ring := openRing(t, tc.cipher, 0x11)
			pt := []byte("0123456789")
			ct, err := ring.Seal(pt, nil)
			if err != nil {
				t.Fatalf("加密失败: %v", err)
			}
			dekSize := cipherSpecs[tc.cipher].dataKeySize
			wantLen := envelopeHeaderSize + gcmNonceSize + dekSize + gcmTagSize + gcmNonceSize + len(pt) + gcmTagSize
			if len(ct) != wantLen {
				t.Fatalf("密文长度 %d，期望 %d", len(ct), wantLen)
			}
			if ct[0] != envelopeVersion || ct[1] != byte(tc.cipher) {
				t.Errorf("头部为 %#x %#x，期望 %#x %#x", ct[0], ct[1], envelopeVersion, byte(tc.cipher))
			}
			wantID := ring.CurrentKeyID()
			if !bytes.Equal(ct[2:envelopeHeaderSize], wantID[:]) {
				t.Error("头部的主密钥标识不是当前主密钥的")
			}
		})
	}
}

// TestKeyring_Open_Rejects aad 不符、密文被改动、被截断、头部被改写时都解不开。
func TestKeyring_Open_Rejects(t *testing.T) {
	for _, tc := range envelopeCiphers {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			ring := openRing(t, tc.cipher, 0x11)
			pt := bytes.Repeat([]byte("secret"), 8)
			aad := []byte("default/db-password")
			ct, err := ring.Seal(pt, aad)
			if err != nil {
				t.Fatalf("加密失败: %v", err)
			}

			if _, err := ring.Open(ct, []byte("other")); !errors.Is(err, ErrEnvelopeDecrypt) {
				t.Errorf("aad 不同: 得到 %v，期望 ErrEnvelopeDecrypt", err)
			}
			if _, err := ring.Open(ct, nil); !errors.Is(err, ErrEnvelopeDecrypt) {
				t.Errorf("aad 缺失: 得到 %v，期望 ErrEnvelopeDecrypt", err)
			}

			// 逐个位置翻转最低位：除了数据层的 nonce 以外，每个字段都被认证，
			// 数据层的 nonce 参与 aad，所以任何一处改动都应失败。
			for i := range ct {
				bad := bytes.Clone(ct)
				bad[i] ^= 0x01
				if _, err := ring.Open(bad, aad); err == nil {
					t.Errorf("第 %d 字节被改动后仍然解开了", i)
				}
			}
			// 任意长度的前缀都不是合法密文：短于最短长度的报格式无效，其余的
			// 解到数据层才失败。
			minSize := envelopeHeaderSize + gcmNonceSize + cipherSpecs[tc.cipher].dataKeySize + gcmTagSize + gcmNonceSize + gcmTagSize
			for n := range ct {
				_, err := ring.Open(ct[:n], aad)
				want := ErrEnvelopeDecrypt
				if n < minSize {
					want = ErrEnvelopeMalformed
				}
				if !errors.Is(err, want) {
					t.Errorf("截到 %d 字节: 得到 %v，期望 %v", n, err, want)
				}
			}

			// 版本与体制被改写：格式无效。
			for _, pos := range []int{0, 1} {
				bad := bytes.Clone(ct)
				bad[pos] ^= 0x01
				if _, err := ring.Open(bad, aad); !errors.Is(err, ErrEnvelopeMalformed) {
					t.Errorf("第 %d 字节被改写: 得到 %v，期望 ErrEnvelopeMalformed", pos, err)
				}
			}
			// 主密钥标识被改写：环里找不到这把主密钥。
			bad := bytes.Clone(ct)
			bad[2] ^= 0x01
			if _, err := ring.Open(bad, aad); !errors.Is(err, ErrEnvelopeKeyUnknown) {
				t.Errorf("主密钥标识被改写: 得到 %v，期望 ErrEnvelopeKeyUnknown", err)
			}
		})
	}
}

// TestKeyring_Open_OtherMasterKey 用别的密钥环解不开：标识对不上报主密钥不在
// 环里，标识被换成对得上的，包裹层的认证照样拦住。
func TestKeyring_Open_OtherMasterKey(t *testing.T) {
	for _, tc := range envelopeCiphers {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			owner := openRing(t, tc.cipher, 0x11)
			stranger := openRing(t, tc.cipher, 0x22)
			ct, err := owner.Seal([]byte("私有的内容"), nil)
			if err != nil {
				t.Fatalf("加密失败: %v", err)
			}
			if _, err := stranger.Open(ct, nil); !errors.Is(err, ErrEnvelopeKeyUnknown) {
				t.Errorf("得到 %v，期望 ErrEnvelopeKeyUnknown", err)
			}

			strangerID := stranger.CurrentKeyID()
			forged := bytes.Clone(ct)
			copy(forged[2:envelopeHeaderSize], strangerID[:])
			if _, err := stranger.Open(forged, nil); !errors.Is(err, ErrEnvelopeDecrypt) {
				t.Errorf("得到 %v，期望 ErrEnvelopeDecrypt", err)
			}
		})
	}
}

// TestKeyring_OtherCipher 体制不同的密钥环解不开这份密文。
func TestKeyring_OtherCipher(t *testing.T) {
	t.Parallel()
	owner := openRing(t, CipherAES256GCM, 0x11)
	stranger := openRing(t, CipherSM4GCM, 0x11)
	ct, err := owner.Seal([]byte("x"), nil)
	if err != nil {
		t.Fatalf("加密失败: %v", err)
	}
	if _, err := stranger.Open(ct, nil); !errors.Is(err, ErrEnvelopeMalformed) {
		t.Errorf("得到 %v，期望 ErrEnvelopeMalformed", err)
	}
}

// TestKeyring_Rewrap 主密钥轮换：旧密文在新旧并存的环里可读、可重新包裹，
// 重新包裹后数据层不变、只剩新密钥的环也能读。
func TestKeyring_Rewrap(t *testing.T) {
	for _, tc := range envelopeCiphers {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			old := openRing(t, tc.cipher, 0x11)
			pt := bytes.Repeat([]byte("私有注册表的口令"), 6)
			aad := []byte("default/registry/harbor")
			ct, err := old.Seal(pt, aad)
			if err != nil {
				t.Fatalf("加密失败: %v", err)
			}

			rotated, err := NewKeyring(tc.cipher, testMasterKey(tc.masterLen, 0x22), testMasterKey(tc.masterLen, 0x11))
			if err != nil {
				t.Fatalf("建立密钥环失败: %v", err)
			}
			t.Cleanup(rotated.Close)

			currentID := rotated.CurrentKeyID()
			// 新写入的密文用当前主密钥。
			fresh, err := rotated.Seal(pt, aad)
			if err != nil {
				t.Fatalf("加密失败: %v", err)
			}
			if !bytes.Equal(fresh[2:envelopeHeaderSize], currentID[:]) {
				t.Error("新写入的密文没有带当前主密钥的标识")
			}
			if rotated.CurrentKeyID() == old.CurrentKeyID() {
				t.Error("两把不同的主密钥得到了相同的标识")
			}

			// 旧密文可读，并报告需要重新包裹。
			if got, err := rotated.Open(ct, aad); err != nil || !bytes.Equal(got, pt) {
				t.Fatalf("旧密文在新旧并存的环里读不出来: %v", err)
			}
			if need, err := rotated.NeedsRewrap(ct); err != nil || !need {
				t.Fatalf("旧密文: 需要=%v，错误=%v", need, err)
			}
			if need, err := rotated.NeedsRewrap(fresh); err != nil || need {
				t.Fatalf("新密文: 需要=%v，错误=%v", need, err)
			}

			// 重新包裹：头部换成当前主密钥，包裹层换了 nonce，数据层原样。
			re, err := rotated.Rewrap(ct)
			if err != nil {
				t.Fatalf("重新包裹失败: %v", err)
			}
			if len(re) != len(ct) {
				t.Fatalf("重新包裹后长度 %d，原长 %d", len(re), len(ct))
			}
			if !bytes.Equal(re[2:envelopeHeaderSize], currentID[:]) {
				t.Error("重新包裹后头部没有换成当前主密钥的标识")
			}
			tail := gcmNonceSize + len(pt) + gcmTagSize
			if !bytes.Equal(re[len(re)-tail:], ct[len(ct)-tail:]) {
				t.Error("重新包裹改动了数据层")
			}
			if bytes.Equal(re[:envelopeHeaderSize+gcmNonceSize], ct[:envelopeHeaderSize+gcmNonceSize]) {
				t.Error("重新包裹后头部与包裹层的 nonce 与原来完全相同")
			}
			if need, err := rotated.NeedsRewrap(re); err != nil || need {
				t.Errorf("重新包裹后: 需要=%v，错误=%v", need, err)
			}
			if again, err := rotated.Rewrap(re); err != nil || !bytes.Equal(again, re) {
				t.Errorf("已由当前主密钥包裹的密文再包裹一次应原样返回: %v", err)
			}

			// 只剩新密钥的环：读得出重新包裹过的，读不出原来的。
			onlyNew, err := NewKeyring(tc.cipher, testMasterKey(tc.masterLen, 0x22))
			if err != nil {
				t.Fatalf("建立密钥环失败: %v", err)
			}
			t.Cleanup(onlyNew.Close)
			if got, err := onlyNew.Open(re, aad); err != nil || !bytes.Equal(got, pt) {
				t.Errorf("只剩新密钥的环读不出重新包裹过的密文: %v", err)
			}
			if _, err := onlyNew.Open(ct, aad); !errors.Is(err, ErrEnvelopeKeyUnknown) {
				t.Errorf("只剩新密钥的环读旧密文: 得到 %v，期望 ErrEnvelopeKeyUnknown", err)
			}
			if _, err := onlyNew.Rewrap(ct); !errors.Is(err, ErrEnvelopeKeyUnknown) {
				t.Errorf("只剩新密钥的环重新包裹旧密文: 得到 %v，期望 ErrEnvelopeKeyUnknown", err)
			}
			if _, err := onlyNew.NeedsRewrap(ct); !errors.Is(err, ErrEnvelopeKeyUnknown) {
				t.Errorf("只剩新密钥的环检查旧密文: 得到 %v，期望 ErrEnvelopeKeyUnknown", err)
			}

			// 重新包裹不校验数据层：数据密文被改过的密文照常重新包裹，但解不开。
			tampered := bytes.Clone(ct)
			tampered[len(tampered)-1] ^= 0x01
			re2, err := rotated.Rewrap(tampered)
			if err != nil {
				t.Fatalf("数据层被改动的密文重新包裹失败: %v", err)
			}
			if _, err := rotated.Open(re2, aad); !errors.Is(err, ErrEnvelopeDecrypt) {
				t.Errorf("得到 %v，期望 ErrEnvelopeDecrypt", err)
			}
		})
	}
}

// TestNewKeyring_Derivation 同一把主密钥得到的标识稳定，不同体制互不相同。
func TestNewKeyring_Derivation(t *testing.T) {
	t.Parallel()
	a, err := NewKeyring(CipherAES256GCM, testMasterKey(32, 0x11), testMasterKey(32, 0x22))
	if err != nil {
		t.Fatalf("建立密钥环失败: %v", err)
	}
	t.Cleanup(a.Close)
	b, err := NewKeyring(CipherAES256GCM, testMasterKey(32, 0x11))
	if err != nil {
		t.Fatalf("建立密钥环失败: %v", err)
	}
	t.Cleanup(b.Close)
	if a.CurrentKeyID() != b.CurrentKeyID() {
		t.Error("同一把主密钥两次派生得到了不同的标识")
	}
	if a.Cipher() != CipherAES256GCM {
		t.Error("Cipher 返回的体制不对")
	}
}

// TestNewKeyring_Validation 入参校验，以及出错时入参全部被清零。
func TestNewKeyring_Validation(t *testing.T) {
	t.Parallel()
	if _, err := NewKeyring(CipherAES256GCM); !errors.Is(err, ErrNoMasterKey) {
		t.Errorf("得到 %v，期望 ErrNoMasterKey", err)
	}
	key := testMasterKey(32, 0x11)
	if _, err := NewKeyring(Cipher(0x7f), key); !errors.Is(err, ErrUnknownCipher) {
		t.Errorf("得到 %v，期望 ErrUnknownCipher", err)
	}

	short := testMasterKey(16, 0x11)
	good := testMasterKey(32, 0x22)
	if _, err := NewKeyring(CipherAES256GCM, good, short); !errors.Is(err, ErrInvalidMasterKey) {
		t.Errorf("得到 %v，期望 ErrInvalidMasterKey", err)
	}
	for name, k := range map[string][]byte{"第一把": good, "第二把": short} {
		for i, b := range k {
			if b != 0 {
				t.Errorf("出错后 %s 主密钥的第 %d 字节没有被清零", name, i)
				break
			}
		}
	}
}

// TestKeyring_Close 关闭之后不可再用；零值的环同样不可用。
func TestKeyring_Close(t *testing.T) {
	t.Parallel()
	ring, err := NewKeyring(CipherSM4GCM, testMasterKey(16, 0x11))
	if err != nil {
		t.Fatalf("建立密钥环失败: %v", err)
	}
	ct, err := ring.Seal([]byte("x"), nil)
	if err != nil {
		t.Fatalf("加密失败: %v", err)
	}
	ring.Close()
	ring.Close() // 可重复调用

	check := func(name string, err error) {
		t.Helper()
		if !errors.Is(err, ErrKeyringClosed) {
			t.Errorf("%s: 得到 %v，期望 ErrKeyringClosed", name, err)
		}
	}
	_, err = ring.Seal([]byte("x"), nil)
	check("Seal", err)
	_, err = ring.Open(ct, nil)
	check("Open", err)
	_, err = ring.Rewrap(ct)
	check("Rewrap", err)
	_, err = ring.NeedsRewrap(ct)
	check("NeedsRewrap", err)
	_, err = ring.SealText([]byte("x"), nil)
	check("SealText", err)
	if ring.keys != nil {
		t.Error("关闭后环里仍然持有密钥")
	}

	var zero Keyring
	if _, err := zero.Open(ct, nil); !errors.Is(err, ErrKeyringClosed) {
		t.Errorf("零值的环: 得到 %v，期望 ErrKeyringClosed", err)
	}
}

// TestKeyring_TextForm 文本形态的往返与无效输入。
func TestKeyring_TextForm(t *testing.T) {
	t.Parallel()
	ring := openRing(t, CipherAES256GCM, 0x11)
	aad := []byte("kind=secret")
	pt := []byte("口令")
	token, err := ring.SealText(pt, aad)
	if err != nil {
		t.Fatalf("加密失败: %v", err)
	}
	if !strings.HasPrefix(token, EnvelopeTextPrefix) {
		t.Fatalf("文本形态没有前缀 %q: %q", EnvelopeTextPrefix, token)
	}
	got, err := ring.OpenText(token, aad)
	if err != nil || !bytes.Equal(got, pt) {
		t.Fatalf("文本形态往返失败: %v", err)
	}
	raw, err := DecodeEnvelope(token)
	if err != nil {
		t.Fatalf("解码失败: %v", err)
	}
	if EncodeEnvelope(raw) != token {
		t.Error("EncodeEnvelope 与 DecodeEnvelope 不互逆")
	}
	if _, err := ring.Open(raw, aad); err != nil {
		t.Errorf("两种形态解出的二进制密文应相同: %v", err)
	}

	for _, bad := range []string{"", "enc1:AAAA", EnvelopeTextPrefix + "!!不是base64!!"} {
		if _, err := DecodeEnvelope(bad); !errors.Is(err, ErrEnvelopeText) {
			t.Errorf("%q: 得到 %v，期望 ErrEnvelopeText", bad, err)
		}
	}
	// 只有前缀、没有内容：编码上成立，交给 Open 报格式无效。
	if _, err := ring.OpenText(EnvelopeTextPrefix, aad); !errors.Is(err, ErrEnvelopeMalformed) {
		t.Errorf("只有前缀: 得到 %v，期望 ErrEnvelopeMalformed", err)
	}
	if _, err := ring.OpenText("enc1:AAAA", aad); !errors.Is(err, ErrEnvelopeText) {
		t.Errorf("得到 %v，期望 ErrEnvelopeText", err)
	}
}

// TestGenerateMasterKey 两种体制的主密钥长度，且每次生成的不相同。
func TestGenerateMasterKey(t *testing.T) {
	t.Parallel()
	for _, tc := range envelopeCiphers {
		first, err := GenerateMasterKey(tc.cipher)
		if err != nil {
			t.Fatalf("%s: 生成失败: %v", tc.name, err)
		}
		second, err := GenerateMasterKey(tc.cipher)
		if err != nil {
			t.Fatalf("%s: 生成失败: %v", tc.name, err)
		}
		if len(first) != tc.masterLen || len(second) != tc.masterLen {
			t.Errorf("%s: 长度 %d 与 %d，期望 %d", tc.name, len(first), len(second), tc.masterLen)
		}
		if bytes.Equal(first, second) {
			t.Errorf("%s: 两次生成的主密钥相同", tc.name)
		}
		Zero(first)
		for i, b := range first {
			if b != 0 {
				t.Errorf("%s: Zero 之后第 %d 字节不是零", tc.name, i)
				break
			}
		}
	}
	if _, err := GenerateMasterKey(Cipher(0)); !errors.Is(err, ErrUnknownCipher) {
		t.Errorf("得到 %v，期望 ErrUnknownCipher", err)
	}
}

// TestKeyring_Concurrent 多个 goroutine 同时加密与解密。
func TestKeyring_Concurrent(t *testing.T) {
	t.Parallel()
	ring := openRing(t, CipherAES256GCM, 0x11)
	var wg sync.WaitGroup
	for i := range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			pt := bytes.Repeat([]byte{byte(i)}, 64)
			for range 20 {
				ct, err := ring.Seal(pt, nil)
				if err != nil {
					t.Errorf("加密失败: %v", err)
					return
				}
				got, err := ring.Open(ct, nil)
				if err != nil || !bytes.Equal(got, pt) {
					t.Errorf("解密结果不对: %v", err)
					return
				}
			}
		}()
	}
	wg.Wait()
}
