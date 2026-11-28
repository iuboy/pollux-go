// See doc.go for the package documentation (godoc convention).
// This file: generator, cache, and read-only parsing helpers.
package crl

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"log/slog"
	"math/big"
	"sync"
	"time"

	polluxsmx509 "github.com/iuboy/pollux-go/smx509"
)

// pemTypeCRL is the PEM block type for X.509 CRLs.
const pemTypeCRL = "X509 CRL"

// Generator CRL 生成器接口
type Generator interface {
	// Generate 生成 CRL
	Generate(ctx context.Context) ([]byte, error)

	// GenerateWithOptions 使用选项生成 CRL
	GenerateWithOptions(ctx context.Context, opts *GenerateOptions) ([]byte, error)

	// Update 更新 CRL
	Update(ctx context.Context) error

	// Get 获取缓存的 CRL
	Get() []byte

	// StartAutoUpdate 启动自动更新。interval 必须为正：time.NewTicker 对
	// 非正 interval 会 panic，且 panic 发生在子 goroutine 内不可 recover
	// (直接崩溃进程)，故前置校验并返回错误。
	StartAutoUpdate(interval time.Duration) error

	// StopAutoUpdate 停止自动更新
	StopAutoUpdate()
}

// GenerateOptions CRL 生成选项
type GenerateOptions struct {
	// ThisUpdate CRL 的生效时间
	ThisUpdate time.Time

	// NextUpdate CRL 的下次更新时间
	NextUpdate time.Time

	// RevokedCertificates 已撤销证书列表（如果为空则从存储获取）
	RevokedCertificates []*RevokedCertificate

	// Number CRL 序列号。0（默认）表示自动递增：有持久序号源时向源取下一个，
	// 否则取本生成器已签发编号 +1。非零为显式序号，必须大于本生成器已签发的
	// 最大编号；配置了持久序号源（见 NumberSource）的生成器拒绝显式序号——
	// 它无法对照源里的最大编号校验，重启后会放行编号回退的 CRL。
	Number int
}

// RevokedCertificate 已撤销证书
type RevokedCertificate struct {
	// 序列号
	Serial string

	// 撤销原因
	Reason polluxsmx509.CRLReason

	// 撤销时间
	RevokedAt time.Time

	// 过期时间
	ExpiresAt time.Time
}

// RFC 5280 §5.3.1 CRLReason 常量（别名，指向 pollux-go/smx509）。
const (
	ReasonUnspecified          = polluxsmx509.ReasonUnspecified
	ReasonKeyCompromise        = polluxsmx509.ReasonKeyCompromise
	ReasonCACompromise         = polluxsmx509.ReasonCACompromise
	ReasonAffiliationChanged   = polluxsmx509.ReasonAffiliationChanged
	ReasonSuperseded           = polluxsmx509.ReasonSuperseded
	ReasonCessationOfOperation = polluxsmx509.ReasonCessationOfOperation
	ReasonCertificateHold      = polluxsmx509.ReasonCertificateHold
	ReasonRemoveFromCRL        = polluxsmx509.ReasonRemoveFromCRL
	ReasonPrivilegeWithdrawn   = polluxsmx509.ReasonPrivilegeWithdrawn
	ReasonAACompromise         = polluxsmx509.ReasonAACompromise
)

// crlGenerator CRL 生成器实现
type crlGenerator struct {
	authority   Authority
	cache       Cache
	issuerKeyID string // 限定该生成器只覆盖此 issuer 签发的证书（空=全量，单 issuer 兼容）

	// genMu 把一次生成整体串行化：取吊销列表 → 取序号 → 签名 → 发布四步在
	// 同一临界区内按序完成。序号在取列表之后才分配，两次并发的生成会交错成：
	// B 取到旧列表，A 取到含新吊销的列表，A 拿到较大序号并发布，随后 B 把
	// 序号较小、列表较旧的 CRL 发布出去——刚吊销的证书从对外的 CRL 里消失，
	// 直到下一次刷新（有效期是刷新间隔的两倍，这张漏撤销的 CRL 始终在有效
	// 期内）。串行化后「取列表的顺序 = 序号顺序 = 发布顺序」。持锁期间会调用
	// Authority 与 NumberSource：同一生成器的生成本来就应当逐次进行。
	genMu sync.Mutex

	mu             sync.RWMutex
	lastCRL        []byte
	lastUpdateTime time.Time
	crlNumber      int
	// numberSource 持久序号源（server 注入 DB 实现）；nil 时退回进程内计数
	// （仅测试/无 DB 场景——重启归零，不符合 §5.2.3）。
	numberSource func() (int, error)
	validity     time.Duration // CRL 有效期（nextUpdate - thisUpdate）

	stopCh   chan struct{}
	once     sync.Once
	stopOnce sync.Once
}

// Authority CRL 所需的权威接口
type Authority interface {
	// GetRevokedList 获取已撤销证书列表
	GetRevokedList(ctx context.Context) ([]*RevokedCertificate, error)

	// GetRevokedListByIssuer 获取指定 issuer 的已撤销证书列表（多 issuer CRL 路由用）。
	// issuerKeyID 为 issuer SubjectKeyIdentifier（hex），严格匹配（无空值回退）。
	GetRevokedListByIssuer(ctx context.Context, issuerKeyID string) ([]*RevokedCertificate, error)

	// GetCertificateChain 获取证书链
	GetCertificateChain() []*x509.Certificate

	// GetIntermediateCA 获取中级 CA 证书
	GetIntermediateCA() *x509.Certificate

	// GetIntermediateKey 获取中级 CA 签名能力
	GetIntermediateKey() crypto.Signer
}

// Cache CRL 缓存接口
type Cache interface {
	// Set 设置 CRL
	Set(crl []byte)

	// Get 获取 CRL
	Get() []byte

	// Clear 清空 CRL
	Clear()
}

// memoryCache 内存 CRL 缓存实现
type memoryCache struct {
	mu  sync.RWMutex
	crl []byte
}

// NewMemoryCache 创建内存 CRL 缓存
func NewMemoryCache() Cache {
	return &memoryCache{}
}

// NewMemoryCRLCache 创建内存 CRL 缓存（NewMemoryCache 的语义化别名）。
//
// 保留两名的理由：通用名 NewMemoryCache 与包名 crl 组合读作 crl.NewMemoryCache
// 已足够清晰；NewMemoryCRLCache 为自述完整名，供偏好显式命名的调用方使用。
func NewMemoryCRLCache() Cache {
	return &memoryCache{}
}

func (m *memoryCache) Set(crl []byte) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.crl = crl
}

func (m *memoryCache) Get() []byte {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.crl
}

func (m *memoryCache) Clear() {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.crl = nil
}

// SetNumberSource 注入持久序号源（生成器构造后装配期调用）。
// 与 Generate 的读取同受 g.mu 保护（装配期与首个生成请求并发的安全兜底）。
func (g *crlGenerator) SetNumberSource(src NumberSource) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.numberSource = src
}

// NumberSource 返回该 issuer 的下一个 CRL 序号（由 server 注入持久实现）。
type NumberSource func() (int, error)

// NewGeneratorWithNumberSource 创建带持久序号源的生成器（RFC 5280 §5.2.3：
// 序号须跨重启/跨生成器实例单调）。
func NewGeneratorWithNumberSource(auth Authority, cache Cache, issuerKeyID string, src NumberSource) Generator {
	g := NewGeneratorWithIssuer(auth, cache, issuerKeyID)
	if cg, ok := g.(*crlGenerator); ok {
		cg.numberSource = src
	}
	return g
}

// NewGenerator 创建 CRL 生成器
func NewGenerator(auth Authority, cache Cache) Generator {
	return &crlGenerator{
		authority: auth,
		cache:     cache,
		stopCh:    make(chan struct{}),
	}
}

// NewGeneratorWithIssuer 创建限定到指定 issuer 的 CRL 生成器（多 issuer 路由用）。
// issuerKeyID 非空时，仅覆盖该 issuer 签发的撤销记录。空则退化为全量（单 issuer）。
func NewGeneratorWithIssuer(auth Authority, cache Cache, issuerKeyID string) Generator {
	return &crlGenerator{
		authority:   auth,
		cache:       cache,
		issuerKeyID: issuerKeyID,
		stopCh:      make(chan struct{}),
	}
}

// Generate 生成 CRL
func (g *crlGenerator) Generate(ctx context.Context) ([]byte, error) {
	// Number: 0 是"自动递增"哨兵——GenerateWithOptions 会用 g.crlNumber+1。
	// RFC 5280 §5.2.3 要求 CRL number 单调递增；此前恒为 0 违反该约束。
	g.mu.RLock()
	validity := g.validity
	g.mu.RUnlock()
	if validity <= 0 {
		validity = 24 * time.Hour // 默认有效期
	}
	return g.GenerateWithOptions(ctx, &GenerateOptions{
		ThisUpdate: time.Now().UTC(),
		NextUpdate: time.Now().Add(validity).UTC(),
		Number:     0,
	})
}

// GenerateWithOptions 使用选项生成 CRL
func (g *crlGenerator) GenerateWithOptions(ctx context.Context, opts *GenerateOptions) ([]byte, error) {
	// 显式拒绝 nil opts：下方直接解引用 opts.RevokedCertificates 会 panic，
	// 且该函数被 autoUpdateLoop 后台 goroutine 调用——那里的 panic 不可
	// recover，会打崩整个进程。
	if opts == nil {
		return nil, fmt.Errorf("crl: nil GenerateOptions")
	}
	// 整次生成串行化（见 genMu 字段注释）。nil 检查在前，这条错误路径不取锁。
	g.genMu.Lock()
	defer g.genMu.Unlock()
	// 获取已撤销证书列表。
	// len()==0 即回源存储：nil 与空切片一律视为"未指定"——空切片常来自
	// JSON 反序列化产物，若据其签发"空名单"权威 CRL，所有已撤销证书会在
	// 依赖方恢复有效（比漏一条严重得多）。存储返回的真实空列表照常签发。
	revokedList := opts.RevokedCertificates
	if len(revokedList) == 0 {
		var err error
		// issuer 限定：多 issuer 部署时每个生成器只覆盖对应 issuer 的撤销记录。
		if g.issuerKeyID != "" {
			revokedList, err = g.authority.GetRevokedListByIssuer(ctx, g.issuerKeyID)
		} else {
			revokedList, err = g.authority.GetRevokedList(ctx)
		}
		if err != nil {
			return nil, err
		}
	}

	// 构建撤销证书列表。序列号解析失败或非正数（RFC 5280 要求正整数）
	// 一律 fail-closed 拒绝本轮签发：静默跳过会把缺员名单签成权威 CRL，
	// 造成漏撤销。
	revokedCerts := make([]x509.RevocationListEntry, 0, len(revokedList))
	var invalidSerials []string
	for _, revoked := range revokedList {
		serial := new(big.Int)
		// authority 以十进制存储序列号（cert.SerialNumber.String()），此处按十进制解析。
		// 此前用 base 16 解析十进制串会得到数值不同的 serial，导致 CRL 里的撤销号
		// 与实际证书号对不上（撤销检测失效）。
		if _, ok := serial.SetString(revoked.Serial, 10); !ok || serial.Sign() <= 0 {
			invalidSerials = append(invalidSerials, revoked.Serial)
			continue
		}

		// 创建撤销条目。撤销原因（RFC 5280 §5.3.1 reasonCode, OID 2.5.29.21）
		// 必须经 ReasonCode 字段携带：Go 1.26 序列化只认该字段，此前手工
		// CreateCRLReasonExtension 塞 Extensions 的写法被静默忽略——CRL 里
		// 的原因全部退化为 unspecified。
		reason := int(revoked.Reason)
		// RFC 5280 §5.3.1 reasonCode ∈ {0..6, 8, 9, 10}(7 未分配)。
		// 越界值会产出不合规格的 CRL,被严格解析方(Windows/严格 OpenSSL)
		// 拒收整张 CRL → 撤销传播失败,故在生成端拦截。
		if reason < 0 || reason > 10 || reason == 7 {
			return nil, fmt.Errorf("crl: 撤销原因码 %d 超出 RFC 5280 §5.3.1 范围(0-6/8-10,7 未分配), serial %s", reason, revoked.Serial)
		}
		entry := x509.RevocationListEntry{
			SerialNumber:   serial,
			RevocationTime: revoked.RevokedAt.UTC(),
			ReasonCode:     reason,
		}

		// invalidityDate（2.5.29.24）不再编码：RFC 5280 §5.3.2 定义其为
		// "CA 已知/怀疑证书失效的日期"，此前误用证书自然到期时间（NotAfter），
		// 属错误断言。本系统不单独追踪失效感知时间，故省略该可选扩展。

		revokedCerts = append(revokedCerts, entry)
	}
	if len(invalidSerials) > 0 {
		shown := invalidSerials
		if len(shown) > 5 {
			shown = shown[:5]
		}
		return nil, fmt.Errorf("crl: %d 条撤销记录序列号非法（须为十进制正整数），拒绝签发以防漏撤销: %v",
			len(invalidSerials), shown)
	}

	// 获取中级 CA 证书和私钥
	x509Cert := g.authority.GetIntermediateCA()
	key := g.authority.GetIntermediateKey()
	// 与 SM2 路径（polluxsmx509.CreateRevocationList 的三重 nil 检查）对齐：
	// 标准库 x509.CreateRevocationList 对 nil issuer/signer 会直接空指针
	// panic。此处处于 autoUpdateLoop 后台 goroutine，panic 不可 recover、
	// 打崩进程，故在调用前显式校验并返回清晰错误。
	if x509Cert == nil {
		return nil, fmt.Errorf("crl: Authority.GetIntermediateCA 返回 nil 证书，无法签发 CRL")
	}
	if key == nil {
		return nil, fmt.Errorf("crl: Authority.GetIntermediateKey 返回 nil 密钥，无法签发 CRL")
	}

	// 设置默认时间
	now := opts.ThisUpdate
	if now.IsZero() {
		now = time.Now().UTC()
	}

	nextUpdate := opts.NextUpdate
	if nextUpdate.IsZero() {
		nextUpdate = now.Add(24 * time.Hour).UTC()
	}

	var crlBytes []byte
	var err error

	// CRL number 单调递增（RFC 5280 §5.2.3）。opts.Number == 0 表示"自动递增"
	// 哨兵；显式非零值（测试/外部触发用）同样必须大于本生成器已签发的最大
	// 编号——显式给小号/负数会产出编号回退的 CRL，被严格依赖方拒收。
	//
	// 并发安全：编号的读取+校验+回写必须在同一临界区内完成（autoUpdateLoop
	// 与 HTTP Generate 并发时不违反单调/唯一）。持久源（numberSource，通常
	// 是 DB）在 mu 锁外调用以避免持锁阻塞，锁内仍校验其返回值——DB 回退同样
	// 被拒。签发失败会跳号（可接受，§5.2.3 只要求单调不要求连续）。
	g.mu.Lock()
	numberSource := g.numberSource
	effectiveNumber := opts.Number
	if effectiveNumber == 0 {
		if numberSource != nil {
			g.mu.Unlock()
			n, nErr := numberSource()
			if nErr != nil {
				return nil, fmt.Errorf("分配持久 CRL 序号失败: %w", nErr)
			}
			effectiveNumber = n
			g.mu.Lock()
		} else {
			effectiveNumber = g.crlNumber + 1
		}
	} else if numberSource != nil {
		// 显式序号只能对照本进程的计数器校验。配置了持久序号源之后，已签发
		// 的最大编号在源里——重启后本进程计数器归零，无从判断显式值是否回退。
		// 此前放行：重启后一个过期的显式序号就能签出编号倒退的 CRL（严格依赖方
		// 拒收；宽松依赖方接受一张可能基于旧列表的 CRL）。fail-closed 拒绝。
		g.mu.Unlock()
		return nil, fmt.Errorf("crl: 配置持久序号源后不接受显式 CRL number %d（无法对照已签发的最大编号校验）", effectiveNumber)
	}
	if effectiveNumber < 0 {
		g.mu.Unlock()
		return nil, fmt.Errorf("crl: CRL number 不能为负数: %d", effectiveNumber)
	}
	if effectiveNumber <= g.crlNumber {
		g.mu.Unlock()
		return nil, fmt.Errorf("crl: CRL number %d 未大于已签发编号 %d（RFC 5280 §5.2.3 单调性）",
			effectiveNumber, g.crlNumber)
	}
	g.crlNumber = effectiveNumber // reserve（含显式路径），防并发拿到相同值
	g.mu.Unlock()

	// SM2: use pollux smx509 for SM2+SM3 signing (GM/T 0009-2012)
	if polluxsmx509.IsSM2Key(key) {
		crlBytes, err = polluxsmx509.CreateRevocationList(&x509.RevocationList{
			RevokedCertificateEntries: revokedCerts,
			Number:                    big.NewInt(int64(effectiveNumber)),
			ThisUpdate:                now,
			NextUpdate:                nextUpdate,
		}, x509Cert, key)
		if err != nil {
			return nil, fmt.Errorf("crl: SM2 CRL creation failed: %w", err)
		}
	} else {
		// 非 SM2 密钥使用标准库
		crlBytes, err = x509.CreateRevocationList(rand.Reader, &x509.RevocationList{
			RevokedCertificateEntries: revokedCerts,
			Number:                    big.NewInt(int64(effectiveNumber)),
			ThisUpdate:                now,
			NextUpdate:                nextUpdate,
		}, x509Cert, key)
		if err != nil {
			return nil, err
		}
	}

	// 编码为 PEM
	crlPEM := pem.EncodeToMemory(&pem.Block{
		Type:  pemTypeCRL,
		Bytes: crlBytes,
	})

	// 更新缓存（effectiveNumber 已在 reserve 阶段回写，这里只更新 CRL 内容）
	g.mu.Lock()
	g.lastCRL = crlPEM
	g.lastUpdateTime = time.Now()
	g.mu.Unlock()

	// 保存到缓存
	if g.cache != nil {
		g.cache.Set(crlPEM)
	}

	return crlPEM, nil
}

// Update 更新 CRL
func (g *crlGenerator) Update(ctx context.Context) error {
	_, err := g.Generate(ctx)
	return err
}

// Get 获取缓存的 CRL。返回共享底层数组——调用方不得修改(需要可写
// 副本时自行 copy)。
func (g *crlGenerator) Get() []byte {
	g.mu.RLock()
	defer g.mu.RUnlock()

	if g.cache != nil {
		if crl := g.cache.Get(); crl != nil {
			return crl
		}
	}

	return g.lastCRL
}

// StartAutoUpdate 启动自动更新。
// CRL 有效期设为 2*interval，保证 ticker 触发刷新时 CRL 仍有 interval
// 时长的有效期（RFC 5280 §5.2.6：nextUpdate 之后的 CRL 不应被信任为
// 完整撤销集合——有效期 > 刷新间隔消除过期窗口）。
//
// interval 非正返回错误而非进入 ticker：time.NewTicker 对非正 interval
// panic，且 panic 位于子 goroutine 不可 recover，会直接崩溃进程。
func (g *crlGenerator) StartAutoUpdate(interval time.Duration) error {
	if interval <= 0 {
		return fmt.Errorf("crl: auto-update interval must be positive, got %v", interval)
	}
	g.once.Do(func() {
		g.mu.Lock()
		g.validity = 2 * interval
		g.mu.Unlock()
		go g.autoUpdateLoop(interval)
	})
	return nil
}

// StopAutoUpdate 停止自动更新。幂等：多次调用安全（sync.Once 保护，
// 避免 graceful shutdown 与 signal handler 双触发时重复 close 导致 panic）。
func (g *crlGenerator) StopAutoUpdate() {
	g.stopOnce.Do(func() {
		close(g.stopCh)
	})
}

// autoUpdateLoop 自动更新循环
func (g *crlGenerator) autoUpdateLoop(interval time.Duration) {
	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	for {
		select {
		case <-ticker.C:
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
			if err := g.Update(ctx); err != nil {
				slog.Error("CRL 自动更新失败，吊销状态可能无法及时传播",
					"error", err)
				cancel() // 确保在所有路径都调用 cancel
				continue
			}
			cancel()

		case <-g.stopCh:
			return
		}
	}
}

// IsExpired 检查 CRL 是否过期
func IsExpired(crlPEM []byte) bool {
	block, _ := pem.Decode(crlPEM)
	if block == nil {
		return true
	}
	if block.Type != pemTypeCRL {
		return true
	}

	crl, err := x509.ParseRevocationList(block.Bytes)
	if err != nil {
		return true
	}

	return time.Now().After(crl.NextUpdate)
}

// crlError CRL 错误
type crlError struct {
	msg string
}

func (e *crlError) Error() string {
	return "crl: " + e.msg
}

// ErrInvalidCRL 无效的 CRL
var ErrInvalidCRL = &crlError{"invalid CRL"}

// GetRevokedSerials 从 CRL 中提取已撤销证书的序列号
func GetRevokedSerials(crlPEM []byte) ([]string, error) {
	block, rest := pem.Decode(crlPEM)
	if block == nil {
		if len(rest) > 0 {
			return nil, fmt.Errorf("无效的 CRL PEM 数据（剩余 %d 字节无法解析）", len(rest))
		}
		return nil, ErrInvalidCRL
	}
	if block.Type != pemTypeCRL {
		return nil, fmt.Errorf("无效的 PEM 块类型: %s（期望 X509 CRL）", block.Type)
	}

	crl, err := x509.ParseRevocationList(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("解析 CRL 失败: %w", err)
	}

	serials := make([]string, 0, len(crl.RevokedCertificateEntries))
	for _, revoked := range crl.RevokedCertificateEntries {
		serials = append(serials, revoked.SerialNumber.String())
	}

	return serials, nil
}

// Record CRL 中单条撤销记录的解析视图（控制台展示用）。
type Record struct {
	// Serial 被撤销证书的序列号（十进制）
	Serial string
	// ReasonCode RFC 5280 §5.3.1 撤销原因码（0 = unspecified/未携带）
	ReasonCode int
	// Reason 原因码对应的可读名（unspecified/keyCompromise/...）
	Reason string
	// RevokedAt 撤销时间
	RevokedAt time.Time
}

// crlReasonNames RFC 5280 §5.3.1 reasonCode 枚举名（7 未分配，供展示）。
var crlReasonNames = map[int]string{
	0: "unspecified", 1: "keyCompromise", 2: "cACompromise",
	3: "affiliationChanged", 4: "superseded", 5: "cessationOfOperation",
	6: "certificateHold", 8: "removeFromCRL", 9: "privilegeWithdrawn",
	10: "aACompromise",
}

// ParseCRLRecords 解析 CRL PEM，返回全部撤销条目（含原因与撤销时间）。
// 解析只读结构、不验签，国密签名的 CRL 同样适用。
func ParseCRLRecords(crlPEM []byte) ([]Record, error) {
	block, _ := pem.Decode(crlPEM)
	if block == nil || block.Type != pemTypeCRL {
		return nil, ErrInvalidCRL
	}
	rl, err := x509.ParseRevocationList(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("解析 CRL 失败: %w", err)
	}
	records := make([]Record, 0, len(rl.RevokedCertificateEntries))
	for _, entry := range rl.RevokedCertificateEntries {
		reason := entry.ReasonCode
		name, ok := crlReasonNames[reason]
		if !ok {
			name = fmt.Sprintf("reason(%d)", reason)
		}
		records = append(records, Record{
			Serial:     entry.SerialNumber.String(),
			ReasonCode: reason,
			Reason:     name,
			RevokedAt:  entry.RevocationTime,
		})
	}
	return records, nil
}

// GetCRLNumber 从 CRL 中提取序列号。CRL number 是任意长度的正整数
// （RFC 5280 §5.2.3），返回拷贝的 *big.Int；CRL 未携带 number 扩展时
// 返回 (nil, nil)。此前返回 int 会在 64 位截断/回绕后产生编号倒退的
// 幻觉（对 big.Int 超过 int64 的 CRL 尤其危险）。
func GetCRLNumber(crlPEM []byte) (*big.Int, error) {
	block, rest := pem.Decode(crlPEM)
	if block == nil {
		if len(rest) > 0 {
			return nil, fmt.Errorf("无效的 CRL PEM 数据（剩余 %d 字节无法解析）", len(rest))
		}
		return nil, ErrInvalidCRL
	}
	if block.Type != pemTypeCRL {
		return nil, fmt.Errorf("无效的 PEM 块类型: %s（期望 X509 CRL）", block.Type)
	}

	crl, err := x509.ParseRevocationList(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("解析 CRL 失败: %w", err)
	}

	if crl.Number == nil {
		return nil, nil
	}

	// 拷贝而非返回内部指针：调用方对返回值的修改不得影响解析结构。
	return new(big.Int).Set(crl.Number), nil
}
