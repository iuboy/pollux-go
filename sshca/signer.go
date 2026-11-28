// See doc.go for the package documentation (godoc convention).
// This file: certificate signing, validation, and the sshAuthority assembly.
package sshca

import (
	"bytes"
	"crypto/rand"
	"crypto/rsa"
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"
)

const (
	// criticalOptionForceCommand 是 user 证书允许的 critical option 之一，
	// 另一个是 criticalOptionSourceAddress。签发白名单与 ValidateCertificate
	// 校验共用。
	criticalOptionForceCommand = "force-command"
	// criticalOptionSourceAddress 把证书限定到指定的源地址（逗号分隔的
	// CIDR 列表）。语义由 sshd 在连接时强制执行；签发端与验证端只校验语法。
	criticalOptionSourceAddress = "source-address"
)

// AllowedKeyTypes 是被签公钥与 CA 密钥的类型白名单，同时约束
// NewCertificateSigner 的 CA 密钥与 CertificateRequest.Key。
// 默认拒绝 ssh-dss（DSA：1024-bit 上限、已被 x/crypto 弃用）与
// 证书类型公钥（*-cert-v01——签证书的密钥本身是证书无意义）。
// 可按部署策略整体替换（替换后 ssh-rsa 条目受 MinRSAKeyBits 约束）。
var AllowedKeyTypes = map[string]bool{
	"ssh-ed25519":         true,
	"ecdsa-sha2-nistp256": true,
	"ecdsa-sha2-nistp384": true,
	"ecdsa-sha2-nistp521": true,
	"ssh-rsa":             true,
}

// MinRSAKeyBits 是 ssh-rsa 类型公钥的最小位数。
const MinRSAKeyBits = 2048

// validateKeyType 校验公钥类型在白名单内且满足强度下限。
func validateKeyType(key ssh.PublicKey) error {
	if !AllowedKeyTypes[key.Type()] {
		return fmt.Errorf("公钥类型 %q 不在允许列表内,拒绝签发", key.Type())
	}
	if key.Type() == "ssh-rsa" {
		if cp, ok := key.(ssh.CryptoPublicKey); ok {
			if rk, ok := cp.CryptoPublicKey().(*rsa.PublicKey); ok && rk.N.BitLen() < MinRSAKeyBits {
				return fmt.Errorf("RSA 公钥 %d 位低于最小要求 %d 位,拒绝签发", rk.N.BitLen(), MinRSAKeyBits)
			}
		}
	}
	return nil
}

// certClockSkew 是 ValidateCertificate 有效期判定的时钟偏差容忍窗口：
// 验证主机与签发方时钟略有漂移时，刚生效/刚过期的证书不应被误判
// （ValidAfter=now 签出的证书在时钟慢 1s 的主机上原本直接验证失败）。
const certClockSkew = 60 * time.Second

// generateCertSerial 生成加密随机的 SSH 证书序列号。
// 此前用 time.Now().Unix() 导致同秒内签发的证书 serial 碰撞——
// CA serial 必须唯一（RFC 4251 §3）。改用 crypto/rand 读 64-bit；
// rand.Read 失败时 fail-closed（此前回退 UnixNano，恰恰在熵源枯竭的
// 故障态下降级为可预测序列号）。
func generateCertSerial() (uint64, error) {
	var buf [8]byte
	if _, err := rand.Read(buf[:]); err != nil {
		return 0, fmt.Errorf("生成证书序列号失败: %w", err)
	}
	// 清零最高位避免某些客户端的有符号 int64 溢出问题。
	return binary.BigEndian.Uint64(buf[:]) &^ (1 << 63), nil
}

// CertificateSigner SSH 证书签名器实现
type CertificateSigner struct {
	signer      ssh.Signer
	certType    CertType
	maxDuration time.Duration
}

// NewCertificateSigner 创建证书签名器。certType 必须是 UserCert 或 HostCert
// 之一——任意 CertType 值会被原样写入证书 wire 字段，产出非法证书。
func NewCertificateSigner(keyPair *KeyPair, certType CertType, maxDuration time.Duration) (*CertificateSigner, error) {
	if keyPair == nil {
		return nil, errors.New("密钥对不能为空")
	}
	if keyPair.PrivateKey == nil {
		return nil, fmt.Errorf("私钥不能为空")
	}
	if certType != UserCert && certType != HostCert {
		return nil, fmt.Errorf("certType 必须是 UserCert 或 HostCert, got %d", int(certType))
	}
	// maxDuration 是 SignCertificate 里有效期上限守卫的唯一数据来源：零值或
	// 负值会让该守卫整体短路（条件为 maxDuration > 0 && …），调用方即可用
	// ValidBefore=MaxInt64 签出约 2262 年才过期的证书——等于静默回到加固前
	// 状态。拒绝非正值，要求显式选择一个上限。
	if maxDuration <= 0 {
		return nil, fmt.Errorf("maxDuration 必须为正时长(零值会使有效期上限守卫失效, got %v)", maxDuration)
	}
	// CA 密钥本身也走类型白名单:DSA CA 签出的证书全部携带 DSA/SHA-1
	// 签名,弱 CA 密钥使整棵信任树失效。
	if err := validateKeyType(keyPair.PrivateKey.PublicKey()); err != nil {
		return nil, fmt.Errorf("CA 密钥不满足要求: %w", err)
	}

	return &CertificateSigner{
		signer:      keyPair.PrivateKey,
		certType:    certType,
		maxDuration: maxDuration,
	}, nil
}

// SignCertificate 签发证书
func (s *CertificateSigner) SignCertificate(req *CertificateRequest) (*Certificate, error) {
	if err := s.validateRequest(req); err != nil {
		return nil, fmt.Errorf("请求验证失败: %w", err)
	}

	// 有效期回填只作用于局部值，不修改调用方的 req（此前 validateRequest
	// 直接回填调用方结构体，是隐藏的副作用）：零值视为未指定。
	now := uint64(time.Now().Unix())
	validAfter := req.ValidAfter
	if validAfter == 0 {
		validAfter = now
	}
	validBefore := req.ValidBefore
	if validBefore == 0 {
		validBefore = now + uint64(s.maxDuration/time.Second)
	}

	if validBefore <= validAfter {
		return nil, fmt.Errorf("证书过期时间必须大于生效时间")
	}

	// 时长上限强制（此前仅 CreateUserCertificateRequest 检查，库层调用方可
	// 自行填 ValidBefore 绕过 24h 上限）。全程 uint64 域比较：原先
	// time.Duration(delta)*time.Second 是 int64 乘法，delta=2^55 时精确
	// 溢出为 0，绕过检查签出超长证书。maxDuration > 0 但 < time.Second 时
	// 商为 0，任何 delta>=1 秒的请求都会被拒绝。
	if s.maxDuration > 0 && uint64(s.maxDuration/time.Second) < validBefore-validAfter {
		return nil, fmt.Errorf("证书有效期 %d 秒超过最大值 %v",
			validBefore-validAfter, s.maxDuration)
	}

	// 创建证书
	serial, err := generateCertSerial()
	if err != nil {
		return nil, err
	}
	cert := &ssh.Certificate{
		Key:             req.Key,
		Serial:          serial,
		CertType:        uint32(s.certType),
		KeyId:           req.KeyID,
		ValidPrincipals: req.ValidPrincipals,
		ValidAfter:      validAfter,
		ValidBefore:     validBefore,
		// 注意：CriticalOptions 和 Extensions 需要在签名前设置
	}

	// 设置关键选项(签发边界白名单校验,失败拒绝签发)
	opts, err := s.buildCriticalOptions(req)
	if err != nil {
		return nil, fmt.Errorf("请求验证失败: %w", err)
	}
	cert.CriticalOptions = opts

	// 设置扩展(签发边界白名单校验,失败拒绝签发)
	exts, err := s.buildExtensions(req)
	if err != nil {
		return nil, fmt.Errorf("请求验证失败: %w", err)
	}
	cert.Extensions = exts

	// 签名证书
	if err := cert.SignCert(rand.Reader, s.signer); err != nil {
		return nil, fmt.Errorf("签名证书失败: %w", err)
	}

	// 转换为证书对象。validateRequest 已保证原始字段 <= math.MaxInt64，
	// 回填值为 now，此处 int64 转换不会回绕为负。
	return &Certificate{
		Certificate:     cert,
		Type:            s.certType,
		KeyID:           req.KeyID,
		ValidPrincipals: req.ValidPrincipals,
		ValidAfter:      time.Unix(int64(validAfter), 0),
		ValidBefore:     time.Unix(int64(validBefore), 0),
	}, nil
}

// SignUserCertificate 签发用户证书
func (s *CertificateSigner) SignUserCertificate(req *CertificateRequest) (*Certificate, error) {
	if s.certType != UserCert {
		return nil, errors.New("此签名器用于用户证书")
	}
	return s.SignCertificate(req)
}

// SignHostCertificate 签发主机证书
func (s *CertificateSigner) SignHostCertificate(req *CertificateRequest) (*Certificate, error) {
	if s.certType != HostCert {
		return nil, fmt.Errorf("此签名器用于主机证书")
	}
	return s.SignCertificate(req)
}

// GetPublicKey 获取签名公钥
func (s *CertificateSigner) GetPublicKey() ssh.PublicKey {
	return s.signer.PublicKey()
}

// GetType 获取签名密钥类型
func (s *CertificateSigner) GetType() string {
	return s.signer.PublicKey().Type()
}

// validateRequest 验证证书请求（纯校验，不修改调用方的 req——回填等
// 副作用属于 SignCertificate 的构造逻辑，直接改写调用方结构体是隐藏副作用）。
func (s *CertificateSigner) validateRequest(req *CertificateRequest) error {
	if req == nil {
		return fmt.Errorf("证书请求不能为空")
	}

	// req.Type 必须与签名器的证书类型一致:历史实现完全忽略该字段,
	// user 签名器会静默把 Type=HostCert 的请求签成 CertType=1(user),
	// 调用方按请求语义以为签的是 host 证书。零值视为未指定(保持直调
	// SignCertificate 不填 Type 的既有用法)。
	if req.Type != 0 && req.Type != s.certType {
		return fmt.Errorf("证书请求 Type(%s)与签名器类型(%s)不一致", req.Type, s.certType)
	}

	if req.Key == nil {
		return fmt.Errorf("公钥不能为空")
	}
	// 被签公钥类型白名单(此前任意 ssh.PublicKey 原样入证——CA 会为
	// ssh-dss 等弱类型背书)。
	if err := validateKeyType(req.Key); err != nil {
		return err
	}

	// Key ID 进 sshd 的 auth.log 与签发方的审计日志，签发边界校验字符与长度
	// （此前只要求非空：换行、ESC 序列、64 KiB 的 ID 都能入证）。
	if err := ValidateKeyID(req.KeyID); err != nil {
		return err
	}

	if err := ValidatePrincipals(req.ValidPrincipals); err != nil {
		return err
	}

	// int64 可表示范围守卫：ValidAfter/ValidBefore 超出 int64 范围时，
	// 下游 time.Unix(int64(...)) 等转换会回绕为负值（配合超大 ValidBefore
	// 可签出过期时间为负的废证书）。ValidAfter 允许 0（未指定，由
	// SignCertificate 回填 now）。
	if req.ValidAfter > math.MaxInt64 {
		return fmt.Errorf("证书生效时间 %d 超出 int64 可表示范围", req.ValidAfter)
	}
	if req.ValidBefore > math.MaxInt64 {
		return fmt.Errorf("证书过期时间 %d 超出 int64 可表示范围", req.ValidBefore)
	}

	// 验证源地址（如果配置了）
	if req.Permissions != nil && len(req.Permissions.SourceAddresses) > 0 {
		if err := ValidateSourceAddresses(req.Permissions.SourceAddresses); err != nil {
			return err
		}
	}

	return nil
}

// buildCriticalOptions 构建关键选项。CA 在签发边界应用与 ValidateCertificate
// 相同的白名单与值校验（签发/验证不对称会让 CA 签出过不了自己验证、或被
// sshd 拒收的证书）：仅接受 force-command（值非空）与 source-address
// （通过 ValidateSourceAddresses，含 Permissions==nil 时请求自带的情况），
// 未知名称一律拒绝。
//
// host 证书不接受任何 critical option，source-address 也不例外：
// ValidateCertificate 对带 critical option 的 host 证书一律拒绝。此前 host
// 签名器会把 Permissions.SourceAddresses 原样写进证书。
func (s *CertificateSigner) buildCriticalOptions(req *CertificateRequest) (map[string]string, error) {
	if s.certType == HostCert {
		if len(req.CriticalOptions) > 0 || (req.Permissions != nil && len(req.Permissions.SourceAddresses) > 0) {
			return nil, errors.New("host 证书不允许携带 critical option（含 source-address），拒绝签发")
		}
		return map[string]string{}, nil
	}

	options := make(map[string]string)

	for _, opt := range req.CriticalOptions {
		switch opt.Name {
		case criticalOptionForceCommand:
			if opt.Value == "" {
				return nil, errors.New("force-command 值不能为空")
			}
		case criticalOptionSourceAddress:
			if err := ValidateSourceAddresses(splitCommaList(opt.Value)); err != nil {
				return nil, fmt.Errorf("source-address 值非法: %w", err)
			}
		default:
			return nil, fmt.Errorf("未识别的 critical option %q，拒绝签发", opt.Name)
		}
		options[opt.Name] = opt.Value
	}

	// 源地址限制
	if req.Permissions != nil && len(req.Permissions.SourceAddresses) > 0 {
		if err := ValidateSourceAddresses(req.Permissions.SourceAddresses); err != nil {
			return nil, err
		}
		options[criticalOptionSourceAddress] = joinAddresses(req.Permissions.SourceAddresses)
	}

	return options, nil
}

// allowedUserExtensions 是 user 证书允许的扩展名白名单(PROTOCOL.certkeys
// 定义的全部 5 个 permit-* 扩展)。
var allowedUserExtensions = map[string]bool{
	"permit-X11-forwarding":   true,
	"permit-agent-forwarding": true,
	"permit-port-forwarding":  true,
	"permit-pty":              true,
	"permit-user-rc":          true,
}

// buildExtensions 构建扩展。host 证书不接受任何请求扩展
// (PROTOCOL.certkeys:"No extensions are defined for host certificates",
// 此前原样拷贝违反该约束);user 证书的扩展名必须落在 permit-* 白名单内
// (与 critical option 同样的签发/验证对称白名单——此前任意名称入证,
// sshd 默认忽略未识别扩展,但 CA 不应为未知语义背书)。
func (s *CertificateSigner) buildExtensions(req *CertificateRequest) (map[string]string, error) {
	extensions := make(map[string]string)

	if s.certType == HostCert {
		if len(req.Extensions) > 0 {
			return nil, fmt.Errorf("host 证书不允许携带扩展(收到 %d 项),拒绝签发", len(req.Extensions))
		}
		return extensions, nil
	}

	for _, ext := range req.Extensions {
		if !allowedUserExtensions[ext.Name] {
			return nil, fmt.Errorf("未识别的扩展 %q,拒绝签发", ext.Name)
		}
		extensions[ext.Name] = ext.Value
	}

	// 根据证书类型添加默认扩展(host 已在上方提前返回,此处仅 user)
	if req.Permissions != nil {
		if req.Permissions.PermitX11Forwarding {
			extensions["permit-X11-forwarding"] = ""
		}
		if req.Permissions.PermitAgentForwarding {
			extensions["permit-agent-forwarding"] = ""
		}
		if req.Permissions.PermitPortForwarding {
			extensions["permit-port-forwarding"] = ""
		}
		if req.Permissions.PermitPTY {
			extensions["permit-pty"] = ""
		}
		if req.Permissions.PermitUserRC {
			extensions["permit-user-rc"] = ""
		}
	}

	return extensions, nil
}

// joinAddresses 连接地址列表
func joinAddresses(addresses []string) string {
	return strings.Join(addresses, ",")
}

// Authority SSH 证书授权机构实现
type sshAuthority struct {
	userSigner  *CertificateSigner
	hostSigner  *CertificateSigner
	maxDuration time.Duration
	// isRevoked 可选的吊销查询(由 NewAuthorityWithRevocation 注入);
	// nil 时 ValidateCertificate 不做吊销检查(由消费方 sshd 的
	// RevokedKeys/KRL 兜底——历史上即如此)。
	isRevoked func(cert *ssh.Certificate) bool
}

// NewAuthority 创建 SSH 证书授权机构(无吊销检查;验证侧吊销由
// sshd RevokedKeys/KRL 兜底,或用 NewAuthorityWithRevocation 接线)。
func NewAuthority(userKeyPair, hostKeyPair *KeyPair, maxDuration time.Duration) (Authority, error) {
	if userKeyPair == nil {
		return nil, fmt.Errorf("用户密钥对不能为空")
	}
	if hostKeyPair == nil {
		return nil, fmt.Errorf("主机密钥对不能为空")
	}

	userSigner, err := NewCertificateSigner(userKeyPair, UserCert, maxDuration)
	if err != nil {
		return nil, fmt.Errorf("创建用户证书签名器失败: %w", err)
	}

	hostSigner, err := NewCertificateSigner(hostKeyPair, HostCert, maxDuration)
	if err != nil {
		return nil, fmt.Errorf("创建主机证书签名器失败: %w", err)
	}

	return &sshAuthority{
		userSigner:  userSigner,
		hostSigner:  hostSigner,
		maxDuration: maxDuration,
	}, nil
}

// NewAuthorityWithRevocation 创建带吊销查询的 SSH 证书授权机构:
// ValidateCertificate 会把已吊销证书(按 isRevoked 谓词,通常查 serial
// 集合/KRL)一并拒绝,而不是仅依赖消费端 sshd 的 RevokedKeys 兜底。
func NewAuthorityWithRevocation(userKeyPair, hostKeyPair *KeyPair, maxDuration time.Duration, isRevoked func(cert *ssh.Certificate) bool) (Authority, error) {
	a, err := NewAuthority(userKeyPair, hostKeyPair, maxDuration)
	if err != nil {
		return nil, err
	}
	if sa, ok := a.(*sshAuthority); ok {
		sa.isRevoked = isRevoked
	}
	return a, nil
}

// Signer 返回签名器
func (a *sshAuthority) Signer() Signer {
	return a.userSigner
}

// HostSigner 返回主机证书签名器。GetSSHHostCAPublicKey 用此获取正确的 host CA
// 公钥（此前 Signer() 仅返回 userSigner → host-ca.pub 返回的是用户 CA 公钥）。
func (a *sshAuthority) HostSigner() Signer {
	return a.hostSigner
}

// CreateUserCertificate 创建用户证书请求
func (a *sshAuthority) CreateUserCertificateRequest(keyID string, publicKey ssh.PublicKey, principals []string, duration time.Duration, permissions *Permissions) (*CertificateRequest, error) {
	if duration > a.maxDuration {
		return nil, fmt.Errorf("证书有效期 %v 超过最大值 %v", duration, a.maxDuration)
	}

	now := uint64(time.Now().Unix())

	return &CertificateRequest{
		Type:            UserCert,
		Key:             publicKey,
		KeyID:           keyID,
		ValidPrincipals: principals,
		ValidAfter:      now,
		ValidBefore:     now + uint64(duration.Seconds()),
		Permissions:     permissions,
	}, nil
}

// CreateHostCertificateRequest 创建主机证书请求
func (a *sshAuthority) CreateHostCertificateRequest(keyID string, publicKey ssh.PublicKey, principals []string, duration time.Duration) (*CertificateRequest, error) {
	if duration > a.maxDuration {
		return nil, fmt.Errorf("证书有效期 %v 超过最大值 %v", duration, a.maxDuration)
	}

	now := uint64(time.Now().Unix())

	return &CertificateRequest{
		Type:            HostCert,
		Key:             publicKey,
		KeyID:           keyID,
		ValidPrincipals: principals,
		ValidAfter:      now,
		ValidBefore:     now + uint64(duration.Seconds()),
		Permissions:     GetDefaultHostPermissions(),
	}, nil
}

// ValidateCertificate 验证一张 SSH 证书：签名 CA 必须是本服务持有的 CA（公钥
// 字节一致），且通过 ssh.CertChecker 的完整校验——CA 签名、critical option、
// 有效期、吊销——再做本包自己的 critical option 白名单与值校验。
//
// principal 匹配不在此列（授权由 SSH 服务端按连接主体判定），见下方
// principalArg。此前的两个缺陷已修：只比较 SignatureKey.Type()（任何同类型
// CA 签发的证书都通过），以及跳过签名验证（伪造证书只要把 SignatureKey
// 填成本 CA 公钥即可）。
func (a *sshAuthority) ValidateCertificate(cert *ssh.Certificate) error {
	if cert == nil {
		return errors.New("证书不能为空")
	}

	// 选 CA 公钥（按证书类型路由到对应 signer）。
	var checkKey ssh.PublicKey
	if CertType(cert.CertType) == UserCert {
		checkKey = a.userSigner.GetPublicKey()
	} else {
		checkKey = a.hostSigner.GetPublicKey()
	}

	// 字节级比对签名 CA 公钥（此前仅比 Type() 字符串）。
	if cert.SignatureKey.Type() != checkKey.Type() {
		return fmt.Errorf("证书签名密钥类型不匹配: %s != %s",
			cert.SignatureKey.Type(), checkKey.Type())
	}
	if !bytes.Equal(cert.SignatureKey.Marshal(), checkKey.Marshal()) {
		return errors.New("证书签名 CA 公钥与本服务 CA 不一致")
	}

	// 密码学签名验证（PROTOCOL.certkeys：未通过 CA 签名验证的证书必须拒绝）。
	// 旧实现跳过签名验证——伪造证书只要把 SignatureKey 字段填成本 CA 公钥
	// 即可通过本端点。CertChecker.CheckCert 内部做 bytesForSigning 签名验证、
	// critical options 授权、有效期校验。
	if cert.Signature == nil {
		return errors.New("证书缺少 CA 签名")
	}
	isUser := CertType(cert.CertType) == UserCert
	checker := &ssh.CertChecker{}
	if isUser {
		checker.IsUserAuthority = func(auth ssh.PublicKey) bool {
			return bytes.Equal(auth.Marshal(), a.userSigner.GetPublicKey().Marshal())
		}
	} else {
		checker.IsHostAuthority = func(auth ssh.PublicKey, _ string) bool {
			return bytes.Equal(auth.Marshal(), a.hostSigner.GetPublicKey().Marshal())
		}
	}
	// principal 匹配对本端点无意义（授权由 SSH 服务端执行时按连接主体判定）——
	// 任取证书自带的一个 principal（若非空）绕过 CheckCert 的主体匹配，
	// 签名/critical option/有效期校验不受影响。
	principalArg := ""
	if len(cert.ValidPrincipals) > 0 {
		principalArg = cert.ValidPrincipals[0]
	}
	// CheckCert 只放行 SupportedCriticalOptions 里列出的 critical option。
	// source-address 必须列入：它的值在下方校验，语义由 sshd 在连接时按源
	// 地址强制执行——x/crypto 自己的服务端认证路径（CertChecker.Authenticate）
	// 同样是在调用 CheckCert 前把它追加进去的。此前漏列：CA 经自己的请求
	// 构造器签出的、带 source-address 的用户证书过不了本验证，下方那段值
	// 校验对它永远走不到。
	checker.SupportedCriticalOptions = []string{criticalOptionForceCommand, criticalOptionSourceAddress}
	if a.isRevoked != nil {
		checker.IsRevoked = a.isRevoked
	}
	// 有效期由 CertChecker 校验,注入带 certClockSkew 偏差容忍的时钟:
	// 正常有效期内用真实时钟(严格语义);证书落在激活偏差带(本机时钟
	// 慢于签发方)或过期偏差带(本机时钟快于签发方)时改用容限时钟,
	// 使 ValidAfter=now 签出的证书在时钟漂移 <= skew 的主机上不再被
	// 误判。偏差带外(超过 skew)仍按原样拒绝。CheckCert 只接受单一
	// 时钟,故按证书所处偏差带选择。
	now := time.Now()
	shim := now
	if uint64(now.Unix()) < cert.ValidAfter {
		shim = now.Add(certClockSkew)
	} else if cert.ValidBefore != math.MaxUint64 && uint64(now.Unix()) >= cert.ValidBefore {
		shim = now.Add(-certClockSkew)
	}
	checker.Clock = func() time.Time { return shim }
	if err := checker.CheckCert(principalArg, cert); err != nil {
		return fmt.Errorf("证书校验失败: %w", err)
	}

	// host 证书不得携带 critical option（PROTOCOL.certkeys：host 证书唯一的
	// 合法 critical option 是保留的空集合）。
	if CertType(cert.CertType) == HostCert && len(cert.CriticalOptions) > 0 {
		return fmt.Errorf("host 证书不允许携带 critical option: %q", criticalOptionNames(cert))
	}

	// 未识别的 critical option 必须拒绝（user 证书仅支持 force-command /
	// source-address，且值需语义合法）。x/crypto v0.31+ 起 CriticalOptions
	// 为 map[string]string，raw 已是 string。
	if CertType(cert.CertType) == UserCert {
		for name, raw := range cert.CriticalOptions {
			switch name {
			case criticalOptionForceCommand:
				if len(raw) == 0 {
					return errors.New("force-command 值不能为空")
				}
			case criticalOptionSourceAddress:
				if err := ValidateSourceAddresses(splitCommaList(raw)); err != nil {
					return fmt.Errorf("source-address 值非法: %w", err)
				}
			default:
				return fmt.Errorf("未识别的 critical option %q，拒绝证书", name)
			}
		}
	}

	return nil
}

// criticalOptionNames 列出证书的 critical option 名（错误信息用）。
func criticalOptionNames(cert *ssh.Certificate) []string {
	names := make([]string, 0, len(cert.CriticalOptions))
	for name := range cert.CriticalOptions {
		names = append(names, name)
	}
	return names
}

// splitCommaList 按逗号切分（source-address 的 wire 格式为逗号连接的 CIDR 列表）。
func splitCommaList(s string) []string {
	var out []string
	cur := strings.Builder{}
	for _, r := range s {
		if r == ',' {
			out = append(out, cur.String())
			cur.Reset()
			continue
		}
		cur.WriteRune(r)
	}
	if cur.Len() > 0 {
		out = append(out, cur.String())
	}
	return out
}
