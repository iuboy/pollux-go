// See doc.go for the package documentation (godoc convention).
// This file: wire-level types (CertType, requests, permissions) and validators.
package sshca

import (
	"errors"
	"fmt"
	"net"
	"time"
	"unicode/utf8"

	"golang.org/x/crypto/ssh"
)

// CertType 证书类型（OpenSSH PROTOCOL.certkeys 线协议值）。
// UserCert=1、HostCert=2 是 OpenSSH wire 固定值——此前 iota 隐式编号
// 导致 UserCert=0、HostCert=1，签发的证书 type 字节错误（sshd 拒绝 /
// host 证书被解析为 user 证书）。与 golang.org/x/crypto/ssh.UserCert/HostCert 对齐。
type CertType int

const (
	// UserCert 用户证书（OpenSSH wire value = 1）
	UserCert CertType = 1
	// HostCert 主机证书（OpenSSH wire value = 2）
	HostCert CertType = 2
)

// String 返回证书类型的字符串表示
func (c CertType) String() string {
	switch c {
	case UserCert:
		return "user"
	case HostCert:
		return "host"
	default:
		return "unknown"
	}
}

// CriticalOption SSH 证书关键选项
type CriticalOption struct {
	Name  string
	Value string
}

// Extension SSH 证书扩展
type Extension struct {
	Name  string
	Value string
}

// CertificateRequest SSH 证书请求
type CertificateRequest struct {
	// Type 证书类型
	Type CertType
	// Key 公钥
	Key ssh.PublicKey
	// KeyID 密钥标识（通常是用户名或主机名）
	KeyID string
	// ValidPrincipals 主体（用户名或主机名）
	ValidPrincipals []string
	// ValidAfter 证书生效时间（Unix 时间戳）
	ValidAfter uint64
	// ValidBefore 证书过期时间（Unix 时间戳）
	ValidBefore uint64
	// CriticalOptions 关键选项
	CriticalOptions []CriticalOption
	// Extensions 扩展
	Extensions []Extension
	// Permissions 权限
	Permissions *Permissions
}

// Permissions SSH 证书权限
type Permissions struct {
	// PermitX11Forwarding 是否允许 X11 转发
	PermitX11Forwarding bool
	// PermitAgentForwarding 是否允许 Agent 转发
	PermitAgentForwarding bool
	// PermitPortForwarding 是否允许端口转发
	PermitPortForwarding bool
	// PermitPTY 是否允许 PTY
	PermitPTY bool
	// PermitUserRC 是否允许用户 RC 文件
	PermitUserRC bool
	// SourceAddress 允许的源地址（CIDR 格式）
	SourceAddresses []string
}

// Certificate 签发的 SSH 证书
type Certificate struct {
	// Certificate SSH 证书
	*ssh.Certificate
	// Type 证书类型
	Type CertType
	// KeyID 密钥标识
	KeyID string
	// ValidPrincipals 主体列表
	ValidPrincipals []string
	// ValidAfter 生效时间
	ValidAfter time.Time
	// ValidBefore 过期时间
	ValidBefore time.Time
}

// Signer SSH 证书签名器接口
type Signer interface {
	// SignCertificate 签发证书
	SignCertificate(req *CertificateRequest) (*Certificate, error)
	// SignUserCertificate 签发用户证书
	SignUserCertificate(req *CertificateRequest) (*Certificate, error)
	// SignHostCertificate 签发主机证书
	SignHostCertificate(req *CertificateRequest) (*Certificate, error)
	// GetPublicKey 获取签名公钥
	GetPublicKey() ssh.PublicKey
	// GetType 获取签名密钥类型
	GetType() string
}

// Authority SSH 证书授权机构接口
type Authority interface {
	// Signer 返回用户证书签名器（兼容历史调用）
	Signer() Signer
	// HostSigner 返回主机证书签名器（GetSSHHostCAPublicKey 用，此前 Signer() 仅返回 userSigner
	// 导致 host-ca.pub 返回的是用户 CA 公钥）
	HostSigner() Signer
	// CreateUserCertificate 创建用户证书请求
	CreateUserCertificateRequest(keyID string, publicKey ssh.PublicKey, principals []string, duration time.Duration, permissions *Permissions) (*CertificateRequest, error)
	// CreateHostCertificateRequest 创建主机证书请求
	CreateHostCertificateRequest(keyID string, publicKey ssh.PublicKey, principals []string, duration time.Duration) (*CertificateRequest, error)
	// ValidateCertificate 验证证书
	ValidateCertificate(cert *ssh.Certificate) error
}

// KeyPair 密钥对
type KeyPair struct {
	PrivateKey ssh.Signer
	PublicKey  ssh.PublicKey
}

// GetDefaultUserPermissions 获取默认用户权限（全 permit-*，ssh-keygen 惯例）。
func GetDefaultUserPermissions() *Permissions {
	return &Permissions{
		PermitX11Forwarding:   true,
		PermitAgentForwarding: true,
		PermitPortForwarding:  true,
		PermitPTY:             true,
		PermitUserRC:          true,
		SourceAddresses:       []string{},
	}
}

// GetDefaultHostPermissions 获取默认主机权限。
// OpenSSH 约定：host 证书不带 permit-* 扩展（这些扩展仅定义于 user 证书），
// 返回全零 Permissions（signer 的 host 分支据此不写任何扩展）。
func GetDefaultHostPermissions() *Permissions {
	return &Permissions{SourceAddresses: []string{}}
}

// ValidatePrincipals 验证主体列表。
// SSH principal（用户名或主机名）按 RFC 4251/4252：字母、数字、点、连字符、
// 下划线。拒绝空白、控制字符、shell 元字符（防止注入 root"; rm -rf / 这类主体）。
func ValidatePrincipals(principals []string) error {
	if len(principals) == 0 {
		return errors.New("主体列表不能为空")
	}

	for _, principal := range principals {
		if principal == "" {
			return fmt.Errorf("主体不能为空字符串")
		}
		// 检查长度限制(%q 防超长主体内的控制字符注入日志)
		if len(principal) > 1024 {
			return fmt.Errorf("主体 %q 超过最大长度 1024", principal)
		}
		// 字符白名单：alnum . _ - （POSIX 用户名/主机名常见字符）。
		// 拒绝空格、引号、分号、管道、反引号等 shell 元字符。
		for _, ch := range principal {
			if !isPrincipalChar(ch) {
				return fmt.Errorf("主体 %q 含非法字符 %q（仅允许字母数字 . _ -）", principal, ch)
			}
		}
	}

	return nil
}

// isPrincipalChar 检查字符是否为允许的 principal 字符。
func isPrincipalChar(ch rune) bool {
	switch {
	case ch >= 'a' && ch <= 'z':
		return true
	case ch >= 'A' && ch <= 'Z':
		return true
	case ch >= '0' && ch <= '9':
		return true
	case ch == '.' || ch == '_' || ch == '-':
		return true
	}
	return false
}

// MaxKeyIDLength 是 Key ID 的字节上限。
const MaxKeyIDLength = 256

// ValidateKeyID 验证证书的 Key ID：非空、不超长、只含可见文本。
//
// OpenSSH 在每次成功认证时把 Key ID 原样写进 auth.log（"ID %s"），签发方
// 的审计日志与证书库同样记录它。换行可以伪造日志行，ESC 序列可以改变
// 终端显示，双向控制字符与零宽字符可以让同一个 ID 显示成另一个样子——
// 与 principal 是同一类注入面，而 principal 早有白名单。Key ID 不像
// principal 那样有稳定的字符集约定（"user@host"、UUID、"host:web-1" 都
// 常见），所以这里只拒绝不可见与改写显示的字符，可见的 Unicode 照常放行。
func ValidateKeyID(keyID string) error {
	if keyID == "" {
		return errors.New("密钥 ID 不能为空")
	}
	if len(keyID) > MaxKeyIDLength {
		return fmt.Errorf("密钥 ID 超过最大长度 %d 字节（got %d）", MaxKeyIDLength, len(keyID))
	}
	if !utf8.ValidString(keyID) {
		return errors.New("密钥 ID 不是合法的 UTF-8 文本")
	}
	for _, ch := range keyID {
		if !isVisibleKeyIDRune(ch) {
			return fmt.Errorf("密钥 ID 含不可见或改写显示的字符 %q", ch)
		}
	}
	return nil
}

// isVisibleKeyIDRune 报告 ch 能否出现在 Key ID 里：排除 C0/C1 控制字符
// （含换行、ESC、CSI）、行/段分隔符、双向控制字符与零宽字符。
func isVisibleKeyIDRune(ch rune) bool {
	switch {
	case ch < 0x20 || ch == 0x7f: // C0 控制字符、DEL
		return false
	case ch >= 0x80 && ch <= 0x9f: // C1 控制字符（含 CSI 0x9b）
		return false
	case ch == 0x2028 || ch == 0x2029: // 行分隔符、段分隔符
		return false
	case ch >= 0x202a && ch <= 0x202f: // 双向嵌入/覆盖/隔离
		return false
	case ch >= 0x2066 && ch <= 0x2069: // 双向隔离
		return false
	case ch >= 0x200b && ch <= 0x200f, ch == 0x2060, ch == 0xfeff: // 零宽字符
		return false
	}
	return true
}

// ValidateSourceAddresses 验证源地址列表。
//
// 拒绝两类会产出"永不匹配的 source-address"的输入（密码学有效但任何
// 客户端永远无法认证的死证书，且本包自身的校验无法发现）：
//   - 空串：OpenSSH 的 addr_match_cidr_list 对空条目报错，整列表无效；
//   - 主机位非零的 CIDR（如 192.168.1.1/24）：OpenSSH 的 addr_pton_cidr
//     要求主机位全零，否则整列表无效（裸 IP 不受影响，默认 /32 全掩码）。
func ValidateSourceAddresses(addresses []string) error {
	for _, addr := range addresses {
		if addr == "" {
			return fmt.Errorf("源地址不能为空字符串（OpenSSH 会拒绝整个 source-address 列表）")
		}
		if ip, network, err := net.ParseCIDR(addr); err == nil {
			if !ip.Equal(network.IP) {
				return fmt.Errorf("源地址 %q 的 CIDR 主机位非零（OpenSSH 要求全零，如 %s），请规范化", addr, network.String())
			}
			continue
		}
		if net.ParseIP(addr) == nil {
			return fmt.Errorf("无效的源地址: %s", addr)
		}
	}

	return nil
}
