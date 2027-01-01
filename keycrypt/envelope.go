// See doc.go for the package documentation (godoc convention).
// This file: envelope encryption (per-record data key wrapped by a KEK
// derived from a master key, with a keyring for rotation).
package keycrypt

import (
	"bytes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"sync"

	"github.com/iuboy/pollux-go/aes"
	"github.com/iuboy/pollux-go/internal/memsecure"
	"github.com/iuboy/pollux-go/sm3"
	"github.com/iuboy/pollux-go/sm4"
)

// 信封密文的二进制形态（版本 1）：
//
//	偏移   长度      字段
//	0      1         版本，恒为 0x01
//	1      1         体制：0x01 为 AES-256-GCM，0x02 为 SM4-GCM
//	2      8         主密钥标识：密钥加密密钥的摘要取前 8 字节
//	10     12        包裹层的 nonce
//	22     48 或 32  被包裹的数据密钥：数据密钥（32 或 16 字节）加 16 字节认证标签
//	其后   12        数据层的 nonce
//	其后   变长      数据密文加 16 字节认证标签
//
// 包裹层的附加认证数据是头部 10 字节；数据层的附加认证数据是数据层的 nonce
// 加调用方给的 aad。数据层不认证包裹层：这样才能在不动数据密文的前提下换一
// 把主密钥重新包裹。换进来的数据密钥解不开数据密文，数据层的认证标签照样
// 会拦住。
const (
	envelopeVersion    byte = 0x01
	envelopeHeaderSize      = 2 + KeyIDSize
	kekInfo                 = "pollux-go/keycrypt envelope kek v1"
	gcmNonceSize            = 12 // AES 与 SM4 的 GCM nonce 都是 12 字节
	gcmTagSize              = 16
)

// Cipher 信封加密使用的认证加密体制。
type Cipher byte

const (
	// CipherAES256GCM 国际体制：AES-256-GCM，密钥加密密钥与数据密钥都是 32 字节，
	// 主密钥须为 32 字节，密钥派生用 HKDF-SHA256。
	CipherAES256GCM Cipher = 0x01
	// CipherSM4GCM 国密体制：SM4-GCM，密钥加密密钥与数据密钥都是 16 字节，
	// 主密钥须为 16 字节，密钥派生用 HKDF-SM3。
	CipherSM4GCM Cipher = 0x02
)

// KeyIDSize 主密钥标识的字节数。
const KeyIDSize = 8

// EnvelopeTextPrefix 信封密文文本形态的前缀，其后是二进制密文的标准 base64。
const EnvelopeTextPrefix = "kenc1:"

var (
	// ErrUnknownCipher Cipher 的取值不在登记的体制里。
	ErrUnknownCipher = errors.New("未知的信封加密体制")

	// ErrNoMasterKey 建立主密钥环时一把主密钥也没给。
	ErrNoMasterKey = errors.New("主密钥环至少需要一把主密钥")

	// ErrInvalidMasterKey 主密钥的长度与体制不符。
	ErrInvalidMasterKey = errors.New("主密钥长度与体制不符")

	// ErrKeyringClosed 主密钥环已关闭，或不是经 NewKeyring 建立的。
	ErrKeyringClosed = errors.New("主密钥环不可用（已关闭）")

	// ErrEnvelopeMalformed 密文不符合信封格式：太短，或版本、体制与密钥环对不上。
	ErrEnvelopeMalformed = errors.New("信封密文格式无效")

	// ErrEnvelopeKeyUnknown 密文带的主密钥标识不在密钥环里：这把主密钥已被
	// 移出，或标识被改动过。
	ErrEnvelopeKeyUnknown = errors.New("信封密文所属的主密钥不在密钥环里")

	// ErrEnvelopeDecrypt 认证失败：主密钥不符，或密文、附加认证数据被改动过。
	// 只给这一个错误，不区分是哪一层、哪个字段失败，不对外提供可区分的口令。
	ErrEnvelopeDecrypt = errors.New("信封解密失败：主密钥不符或密文被改动")

	// ErrEnvelopeText 文本形态无效：前缀不符，或其后的 base64 解不开。
	ErrEnvelopeText = errors.New("信封密文的文本形态无效")
)

// cipherSpec 一种体制在信封加密里用到的全部参数与操作。
type cipherSpec struct {
	masterKeySize int
	dataKeySize   int
	newAEAD       func(key []byte) (cipher.AEAD, error)
	generateKey   func() ([]byte, error)
	generateNonce func() ([]byte, error)
	deriveKEK     func(masterKey []byte) ([]byte, error)
	keyID         func(kek []byte) []byte
}

var cipherSpecs = map[Cipher]*cipherSpec{
	CipherAES256GCM: {
		masterKeySize: aes.KeySize,
		dataKeySize:   aes.KeySize,
		newAEAD:       aes.NewGCM,
		generateKey:   aes.GenerateKey,
		generateNonce: aes.GenerateNonce,
		deriveKEK: func(masterKey []byte) ([]byte, error) {
			prk, err := hkdf.Extract(sha256.New, masterKey, nil)
			if err != nil {
				return nil, err
			}
			defer memsecure.ZeroBytes(prk)
			return hkdf.Expand(sha256.New, prk, kekInfo, aes.KeySize)
		},
		keyID: func(kek []byte) []byte {
			sum := sha256.Sum256(kek)
			return sum[:KeyIDSize]
		},
	},
	CipherSM4GCM: {
		masterKeySize: sm4.KeySize,
		dataKeySize:   sm4.KeySize,
		newAEAD:       sm4.NewGCM,
		generateKey:   sm4.GenerateKey,
		generateNonce: sm4.GenerateNonce,
		deriveKEK: func(masterKey []byte) ([]byte, error) {
			return sm3.HKDF(nil, masterKey, []byte(kekInfo), sm4.KeySize)
		},
		keyID: func(kek []byte) []byte {
			sum := sm3.Sum(kek)
			return sum[:KeyIDSize]
		},
	},
}

// masterKey 一把主密钥在环里的形态：只留派生出的密钥加密密钥与它的标识，
// 主密钥本身不保留。
type masterKey struct {
	kek []byte
	id  [KeyIDSize]byte
}

// Keyring 主密钥环。第一把是当前密钥，用于加密与重新包裹；其余是保留的
// 旧密钥，只用于解密与被重新包裹。轮换主密钥的做法：把新密钥放在第一位、
// 旧密钥顺延着再建一个环，新写入的密文就用新密钥了；旧密文按需用 Rewrap
// 改由新密钥包裹，全部改完后把旧密钥从环里去掉。
//
// 各方法可并发调用。Close 之后不可再用。
//
// 安全局限：与 Go 里的任何 AEAD 一样，分组密码的密钥编排表无法清零，用过的
// 数据密钥要到垃圾回收之后才消失；Close 清零的是环里持有的密钥加密密钥。
type Keyring struct {
	mu     sync.RWMutex
	cipher Cipher
	keys   []masterKey
	closed bool
}

// GenerateMasterKey 生成一把符合 cipher 要求长度的主密钥。
func GenerateMasterKey(c Cipher) ([]byte, error) {
	spec, err := lookupCipher(c)
	if err != nil {
		return nil, err
	}
	return spec.generateKey()
}

// NewKeyring 建立主密钥环。masterKeys 至少一把，第一把是当前密钥；每把的
// 长度须符合 cipher 的要求（AES-256-GCM 为 32 字节，SM4-GCM 为 16 字节）。
//
// 入参的切片会被清零：主密钥只以派生出的密钥加密密钥留在环里，调用方不必
// （也没法）再留一份。还要另外用这把主密钥的调用方，先自己复制一份。
// 同一把主密钥在环里出现两次没有害处，不报错。
//
// 出错时已清零的入参不再恢复。
func NewKeyring(c Cipher, masterKeys ...[]byte) (*Keyring, error) {
	spec, err := lookupCipher(c)
	if err != nil {
		return nil, err
	}
	if len(masterKeys) == 0 {
		return nil, ErrNoMasterKey
	}
	k := &Keyring{cipher: c, keys: make([]masterKey, 0, len(masterKeys))}
	for i, mk := range masterKeys {
		var kek []byte
		var err error
		if len(mk) != spec.masterKeySize {
			err = fmt.Errorf("%w: 第 %d 把给了 %d 字节，%#x 体制要求 %d 字节",
				ErrInvalidMasterKey, i+1, len(mk), byte(c), spec.masterKeySize)
		} else {
			kek, err = spec.deriveKEK(mk)
			if err != nil {
				err = fmt.Errorf("派生密钥加密密钥失败: %w", err)
			}
		}
		memsecure.ZeroBytes(mk)
		if err != nil {
			for _, rest := range masterKeys[i+1:] {
				memsecure.ZeroBytes(rest)
			}
			k.Close()
			return nil, err
		}
		k.keys = append(k.keys, masterKey{kek: kek, id: bytesToKeyID(spec.keyID(kek))})
	}
	return k, nil
}

// Cipher 环的体制。
func (k *Keyring) Cipher() Cipher {
	return k.cipher
}

// CurrentKeyID 当前主密钥的标识，即新写入的密文带的那一个。
func (k *Keyring) CurrentKeyID() [KeyIDSize]byte {
	k.mu.RLock()
	defer k.mu.RUnlock()
	if k.closed || len(k.keys) == 0 {
		return [KeyIDSize]byte{}
	}
	return k.keys[0].id
}

// Seal 加密 plaintext，返回二进制形态的信封密文。aad 不保密，但被认证：
// 打开时给的 aad 必须与加密时相同。aad 可以为空。
//
// 每次调用新产生一把数据密钥，nonce 也每次随机产生，同一明文加密两次得到
// 的密文不同。
func (k *Keyring) Seal(plaintext, aad []byte) ([]byte, error) {
	k.mu.RLock()
	defer k.mu.RUnlock()
	if err := k.usable(); err != nil {
		return nil, err
	}
	return k.seal(plaintext, aad)
}

// Open 解开 Seal 的产物，返回明文。密文所属的主密钥须在环里，aad 须与加密
// 时相同。明文用完由调用方清零（Zero）。
func (k *Keyring) Open(ciphertext, aad []byte) ([]byte, error) {
	k.mu.RLock()
	defer k.mu.RUnlock()
	if err := k.usable(); err != nil {
		return nil, err
	}
	return k.open(ciphertext, aad)
}

// Rewrap 把密文里的数据密钥改由当前主密钥包裹，数据层的 nonce、密文与认证
// 标签原样保留。全程不解开数据层，明文不出现在内存里。
//
// 密文已由当前主密钥包裹时原样返回（一份副本）。本方法不校验数据层：数据
// 密文被改动过的密文，重新包裹后照样解不开。
func (k *Keyring) Rewrap(ciphertext []byte) ([]byte, error) {
	k.mu.RLock()
	defer k.mu.RUnlock()
	if err := k.usable(); err != nil {
		return nil, err
	}
	return k.rewrap(ciphertext)
}

// NeedsRewrap 报告密文是否还没由当前主密钥包裹。主密钥不在环里时返回错误
// （ErrEnvelopeKeyUnknown），这样的密文重新包裹不了。
func (k *Keyring) NeedsRewrap(ciphertext []byte) (bool, error) {
	k.mu.RLock()
	defer k.mu.RUnlock()
	if err := k.usable(); err != nil {
		return false, err
	}
	v, err := k.parse(ciphertext)
	if err != nil {
		return false, err
	}
	if _, err := k.lookup(v.header); err != nil {
		return false, err
	}
	return !bytes.Equal(v.header[2:], k.keys[0].id[:]), nil
}

// Close 清零环里的全部密钥加密密钥，此后环不可再用。可重复调用。
func (k *Keyring) Close() {
	k.mu.Lock()
	defer k.mu.Unlock()
	for i := range k.keys {
		memsecure.ZeroBytes(k.keys[i].kek)
	}
	k.keys = nil
	k.closed = true
}

// SealText 是 Seal 的文本形态：返回 EnvelopeTextPrefix 加密文的标准 base64，
// 适合放进字符串字段。
func (k *Keyring) SealText(plaintext, aad []byte) (string, error) {
	ciphertext, err := k.Seal(plaintext, aad)
	if err != nil {
		return "", err
	}
	return EnvelopeTextPrefix + base64.StdEncoding.EncodeToString(ciphertext), nil
}

// OpenText 解开 SealText 的产物。
func (k *Keyring) OpenText(token string, aad []byte) ([]byte, error) {
	ciphertext, err := DecodeEnvelope(token)
	if err != nil {
		return nil, err
	}
	return k.Open(ciphertext, aad)
}

// EncodeEnvelope 把二进制密文编成文本形态。
func EncodeEnvelope(ciphertext []byte) string {
	return EnvelopeTextPrefix + base64.StdEncoding.EncodeToString(ciphertext)
}

// DecodeEnvelope 是 EncodeEnvelope 的逆操作：前缀不符或 base64 无效时返回
// ErrEnvelopeText。
func DecodeEnvelope(token string) ([]byte, error) {
	if !bytes.HasPrefix([]byte(token), []byte(EnvelopeTextPrefix)) {
		return nil, fmt.Errorf("%w: 前缀不是 %q", ErrEnvelopeText, EnvelopeTextPrefix)
	}
	ciphertext, err := base64.StdEncoding.DecodeString(token[len(EnvelopeTextPrefix):])
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrEnvelopeText, err)
	}
	return ciphertext, nil
}

// Zero 安全清零一个字节切片，用于 Open 返回的明文与不再需要的密钥材料。
func Zero(b []byte) { memsecure.ZeroBytes(b) }

func lookupCipher(c Cipher) (*cipherSpec, error) {
	spec, ok := cipherSpecs[c]
	if !ok {
		return nil, fmt.Errorf("%w: %#x", ErrUnknownCipher, byte(c))
	}
	return spec, nil
}

func bytesToKeyID(b []byte) [KeyIDSize]byte {
	var id [KeyIDSize]byte
	copy(id[:], b)
	return id
}

func (k *Keyring) usable() error {
	if k.closed || len(k.keys) == 0 {
		return ErrKeyringClosed
	}
	return nil
}

// envelopeView 密文各字段在原切片上的切片。
type envelopeView struct {
	header    []byte // 版本、体制、主密钥标识
	wrapNonce []byte
	wrapped   []byte // 数据密钥密文加认证标签
	dataNonce []byte
	body      []byte // 数据密文加认证标签
}

func (k *Keyring) parse(ciphertext []byte) (envelopeView, error) {
	spec := cipherSpecs[k.cipher]
	nonceSize := gcmNonceSize
	wrappedSize := spec.dataKeySize + gcmTagSize
	minSize := envelopeHeaderSize + 2*nonceSize + wrappedSize + gcmTagSize
	if len(ciphertext) < minSize {
		return envelopeView{}, fmt.Errorf("%w: 长度 %d，不足最短的 %d", ErrEnvelopeMalformed, len(ciphertext), minSize)
	}
	if ciphertext[0] != envelopeVersion {
		return envelopeView{}, fmt.Errorf("%w: 版本 %#x，只认 %#x", ErrEnvelopeMalformed, ciphertext[0], envelopeVersion)
	}
	if Cipher(ciphertext[1]) != k.cipher {
		return envelopeView{}, fmt.Errorf("%w: 体制 %#x，密钥环为 %#x", ErrEnvelopeMalformed, ciphertext[1], byte(k.cipher))
	}
	v := envelopeView{}
	v.header = ciphertext[:envelopeHeaderSize]
	v.wrapNonce = ciphertext[envelopeHeaderSize : envelopeHeaderSize+nonceSize]
	v.wrapped = ciphertext[envelopeHeaderSize+nonceSize : envelopeHeaderSize+nonceSize+wrappedSize]
	v.dataNonce = ciphertext[envelopeHeaderSize+nonceSize+wrappedSize : envelopeHeaderSize+2*nonceSize+wrappedSize]
	v.body = ciphertext[envelopeHeaderSize+2*nonceSize+wrappedSize:]
	return v, nil
}

// lookup 按头部带的主密钥标识找主密钥。
func (k *Keyring) lookup(header []byte) (*masterKey, error) {
	for i := range k.keys {
		if bytes.Equal(header[2:], k.keys[i].id[:]) {
			return &k.keys[i], nil
		}
	}
	return nil, ErrEnvelopeKeyUnknown
}

func (k *Keyring) seal(plaintext, aad []byte) ([]byte, error) {
	spec := cipherSpecs[k.cipher]
	cur := &k.keys[0]

	dek, err := spec.generateKey()
	if err != nil {
		return nil, err
	}
	defer memsecure.ZeroBytes(dek)
	dataAEAD, err := spec.newAEAD(dek)
	if err != nil {
		return nil, err
	}
	dataNonce, err := spec.generateNonce()
	if err != nil {
		return nil, err
	}
	dataAAD := make([]byte, 0, len(dataNonce)+len(aad))
	dataAAD = append(dataAAD, dataNonce...)
	dataAAD = append(dataAAD, aad...)

	wrapAEAD, err := spec.newAEAD(cur.kek)
	if err != nil {
		return nil, err
	}
	wrapNonce, err := spec.generateNonce()
	if err != nil {
		return nil, err
	}

	header := make([]byte, envelopeHeaderSize)
	header[0] = envelopeVersion
	header[1] = byte(k.cipher)
	copy(header[2:], cur.id[:])

	out := make([]byte, 0, envelopeHeaderSize+2*len(dataNonce)+spec.dataKeySize+gcmTagSize+len(plaintext)+gcmTagSize)
	out = append(out, header...)
	out = append(out, wrapNonce...)
	out = wrapAEAD.Seal(out, wrapNonce, dek, header)
	out = append(out, dataNonce...)
	out = dataAEAD.Seal(out, dataNonce, plaintext, dataAAD)
	return out, nil
}

func (k *Keyring) open(ciphertext, aad []byte) ([]byte, error) {
	v, err := k.parse(ciphertext)
	if err != nil {
		return nil, err
	}
	mk, err := k.lookup(v.header)
	if err != nil {
		return nil, err
	}
	spec := cipherSpecs[k.cipher]
	wrapAEAD, err := spec.newAEAD(mk.kek)
	if err != nil {
		return nil, err
	}
	dek, err := wrapAEAD.Open(nil, v.wrapNonce, v.wrapped, v.header)
	if err != nil {
		return nil, ErrEnvelopeDecrypt
	}
	defer memsecure.ZeroBytes(dek)
	dataAEAD, err := spec.newAEAD(dek)
	if err != nil {
		return nil, err
	}
	dataAAD := make([]byte, 0, len(v.dataNonce)+len(aad))
	dataAAD = append(dataAAD, v.dataNonce...)
	dataAAD = append(dataAAD, aad...)
	plaintext, err := dataAEAD.Open(nil, v.dataNonce, v.body, dataAAD)
	if err != nil {
		return nil, ErrEnvelopeDecrypt
	}
	return plaintext, nil
}

func (k *Keyring) rewrap(ciphertext []byte) ([]byte, error) {
	v, err := k.parse(ciphertext)
	if err != nil {
		return nil, err
	}
	cur := &k.keys[0]
	if bytes.Equal(v.header[2:], cur.id[:]) {
		return bytes.Clone(ciphertext), nil
	}
	old, err := k.lookup(v.header)
	if err != nil {
		return nil, err
	}
	spec := cipherSpecs[k.cipher]
	oldAEAD, err := spec.newAEAD(old.kek)
	if err != nil {
		return nil, err
	}
	dek, err := oldAEAD.Open(nil, v.wrapNonce, v.wrapped, v.header)
	if err != nil {
		return nil, ErrEnvelopeDecrypt
	}
	defer memsecure.ZeroBytes(dek)
	curAEAD, err := spec.newAEAD(cur.kek)
	if err != nil {
		return nil, err
	}
	wrapNonce, err := spec.generateNonce()
	if err != nil {
		return nil, err
	}

	header := bytes.Clone(v.header) // 版本与体制照旧
	copy(header[2:], cur.id[:])

	out := make([]byte, 0, len(ciphertext))
	out = append(out, header...)
	out = append(out, wrapNonce...)
	out = curAEAD.Seal(out, wrapNonce, dek, header)
	out = append(out, v.dataNonce...)
	out = append(out, v.body...)
	return out, nil
}
