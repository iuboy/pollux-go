package crl

// 2026-11 补审（T40）：同一生成器被并发调用时，对外发布的 CRL 不得回退；
// 以及持久序号源（NumberSource）的单调性与失败语义。
//
// 背景：序号在回源取吊销列表之后才分配，「取列表 → 取序号 → 签名 → 发布」
// 四步并发时会交错，最后发布的可能是序号更小、列表更旧的那一张——刚吊销的
// 证书从对外的 CRL 里消失。fanout 把吊销钩子与定时刷新都接到同一个实例上，
// 并发调用是常态路径。

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"io"
	"math/big"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/iuboy/pollux-go/sm2"
	"github.com/iuboy/pollux-go/smx509"
)

// listAuthority 持有一份可增长的吊销列表；每次回源返回调用时刻的快照。
type listAuthority struct {
	ca   *x509.Certificate
	key  crypto.Signer
	mu   sync.Mutex
	list []*RevokedCertificate
}

func (a *listAuthority) snapshot() []*RevokedCertificate {
	a.mu.Lock()
	defer a.mu.Unlock()
	return append([]*RevokedCertificate(nil), a.list...)
}

// add 记录一条吊销（相当于 authority.Revoke 落库）。
func (a *listAuthority) add(serial string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.list = append(a.list, &RevokedCertificate{Serial: serial, Reason: ReasonKeyCompromise, RevokedAt: time.Now().UTC()})
}

func (a *listAuthority) GetRevokedList(context.Context) ([]*RevokedCertificate, error) {
	return a.snapshot(), nil
}

func (a *listAuthority) GetRevokedListByIssuer(context.Context, string) ([]*RevokedCertificate, error) {
	return a.snapshot(), nil
}

func (a *listAuthority) GetCertificateChain() []*x509.Certificate {
	return []*x509.Certificate{a.ca}
}

func (a *listAuthority) GetIntermediateCA() *x509.Certificate { return a.ca }

func (a *listAuthority) GetIntermediateKey() crypto.Signer { return a.key }

// newP256Authority 构造用标准 P-256 CA 签名的 listAuthority。CA 用原始密钥
// 自签名（闸门必须在建好 CA 之后才装上，否则自签名那一次 Sign 就会被它拦住）。
func newP256Authority(t *testing.T, key *ecdsa.PrivateKey) *listAuthority {
	t.Helper()
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		Subject:               pkix.Name{CommonName: "publish order ca"},
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	ca, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return &listAuthority{ca: ca, key: key}
}

// firstCallGate 签名器：第一次 Sign 阻塞到 release 关闭（并经 entered 通知），
// 之后的调用直接放行。用来把一次生成停在「已取序号、尚未发布」的位置。
type firstCallGate struct {
	crypto.Signer
	entered chan struct{}
	release chan struct{}
	first   atomic.Bool
}

func (s *firstCallGate) Sign(r io.Reader, digest []byte, opts crypto.SignerOpts) ([]byte, error) {
	if s.first.CompareAndSwap(false, true) {
		close(s.entered)
		<-s.release
	}
	return s.Signer.Sign(r, digest, opts)
}

// published 断言对外发布的 CRL（Get 的结果）恰含 want 这些序列号，编号为
// wantNumber，返回实际内容以便断言失败时打印。
func published(t *testing.T, g Generator, wantNumber int64, want ...string) {
	t.Helper()
	got := g.Get()
	if got == nil {
		t.Fatal("nothing published")
	}
	num, err := GetCRLNumber(got)
	if err != nil {
		t.Fatal(err)
	}
	serials, err := GetRevokedSerials(got)
	if err != nil {
		t.Fatal(err)
	}
	if num == nil || num.Int64() != wantNumber {
		t.Errorf("published CRL number = %v, want %d", num, wantNumber)
	}
	if len(serials) != len(want) {
		t.Fatalf("published CRL serials = %v, want %v", serials, want)
	}
	for i := range want {
		if serials[i] != want[i] {
			t.Fatalf("published CRL serials = %v, want %v", serials, want)
		}
	}
}

// TestGenerator_SlowerOlderGenerationDoesNotOverwrite：定时刷新（B）在吊销落库
// 前取到旧列表并停在签名处；吊销自己的生成（A）随后完成发布。B 恢复后，
// 对外的 CRL 必须仍是 A 的那一张（编号更大、含新吊销），不能被 B 的覆盖。
func TestGenerator_SlowerOlderGenerationDoesNotOverwrite(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	gate := &firstCallGate{Signer: key, entered: make(chan struct{}), release: make(chan struct{})}
	auth := newP256Authority(t, key)
	auth.key = gate // 之后的 CRL 签名走闸门
	auth.add("1")
	gen := NewGenerator(auth, NewMemoryCache())

	// B：周期刷新。它取到 [1]、占用编号 1，然后停在签名处。
	bDone := make(chan error, 1)
	go func() { _, err := gen.Generate(context.Background()); bDone <- err }()
	<-gate.entered

	// 吊销落库；吊销钩子的生成 A 与仍在签名的 B 并发。
	auth.add("2")
	aDone := make(chan error, 1)
	go func() { _, err := gen.Generate(context.Background()); aDone <- err }()

	// 放行 B 之前先给 A 一个完成的机会：修复前 A 会先发布，随后被 B 覆盖。
	select {
	case err := <-aDone:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(300 * time.Millisecond):
		// A 在等 B 持有的生成锁（串行化之后应有的行为）。
	}
	close(gate.release)
	if err := <-bDone; err != nil {
		t.Fatal(err)
	}
	// 放行后 A 必须能完成（若上面已收到，这里立即返回）。
	select {
	case err := <-aDone:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the generation triggered by the revocation never finished")
	}

	published(t, gen, 2, "1", "2")
}

// TestGenerator_PublishedNumberIsHighestIssued：并发的一批生成全部结束后，
// 对外发布的必须是编号最大的那一张（序号单调 ⇒ 发布顺序单调）。
func TestGenerator_PublishedNumberIsHighestIssued(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	auth := newP256Authority(t, key)
	const n = 12
	for i := range n {
		auth.add(big.NewInt(int64(i + 1)).String())
	}
	gen := NewGenerator(auth, NewMemoryCache())

	var wg sync.WaitGroup
	errs := make(chan error, n)
	for range n {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := gen.Generate(context.Background()); err != nil {
				errs <- err
			}
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatal(err)
	}

	want := make([]string, n)
	for i := range want {
		want[i] = big.NewInt(int64(i + 1)).String()
	}
	published(t, gen, n, want...)
}

// counterSource 进程内持久序号源：模拟 DB 的自增（跨生成器实例单调）。
type counterSource struct {
	mu     sync.Mutex
	next   int
	failAt int // 第 failAt 次调用返回错误（0 = 从不）
	calls  int
}

func (s *counterSource) number() (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.calls++
	if s.failAt != 0 && s.calls == s.failAt {
		return 0, errors.New("db unavailable")
	}
	s.next++
	return s.next, nil
}

// TestGenerator_NumberSource_SurvivesRestart：持久序号跨生成器实例单调（RFC
// 5280 §5.2.3）；源出错时本轮签发失败，已发布的 CRL 保持不动。
func TestGenerator_NumberSource_SurvivesRestart(t *testing.T) {
	priv, err := sm2.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		Subject:               pkix.Name{CommonName: "number source ca"},
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	der, err := smx509.CreateCertificate(tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatal(err)
	}
	ca, err := smx509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	auth := &listAuthority{ca: ca, key: priv}
	auth.add("10")
	src := &counterSource{}
	cache := NewMemoryCache()

	gen1 := NewGeneratorWithNumberSource(auth, cache, "", src.number)
	for want := int64(1); want <= 3; want++ {
		if _, err := gen1.Generate(context.Background()); err != nil {
			t.Fatalf("generate #%d: %v", want, err)
		}
	}
	// 「重启」：新的生成器实例，进程内计数器归零，只有源知道签到了哪里。
	gen2 := NewGeneratorWithNumberSource(auth, cache, "", src.number)
	if _, err := gen2.Generate(context.Background()); err != nil {
		t.Fatalf("generate after restart: %v", err)
	}
	published(t, gen2, 4, "10")

	// 源出错：签发失败，对外仍是上一张（#4）。
	src.mu.Lock()
	src.failAt = src.calls + 1
	src.mu.Unlock()
	if _, err := gen2.Generate(context.Background()); err == nil {
		t.Fatal("generation succeeded although the number source failed")
	}
	published(t, gen2, 4, "10")

	// 源恢复：从 5 继续，不与已签发的重复。
	if _, err := gen2.Generate(context.Background()); err != nil {
		t.Fatal(err)
	}
	published(t, gen2, 5, "10")
}

// TestGenerator_ExplicitNumberRejectedWithNumberSource：显式序号只能对照本
// 进程的计数器校验，配置了持久序号源的生成器必须拒绝——否则重启后一个
// 过期的显式序号就能签出编号回退的 CRL。
func TestGenerator_ExplicitNumberRejectedWithNumberSource(t *testing.T) {
	auth := newHardeningAuth(t)
	src := &counterSource{}
	gen := NewGeneratorWithNumberSource(auth, NewMemoryCache(), "", src.number)

	_, err := gen.GenerateWithOptions(context.Background(), &GenerateOptions{Number: 5})
	if err == nil {
		t.Fatal("an explicit CRL number was accepted although a persistent number source is configured")
	}
	if !strings.Contains(err.Error(), "持久序号源") {
		t.Fatalf("error should name the persistent number source, got: %v", err)
	}
	if gen.Get() != nil {
		t.Fatal("a rejected explicit number still published a CRL")
	}
	// 自动路径不受影响，且源的计数没有被那次拒绝消耗。
	if _, err := gen.Generate(context.Background()); err != nil {
		t.Fatal(err)
	}
	published(t, gen, 1, "123", "255")
}
