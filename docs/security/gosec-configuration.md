# gosec 配置说明

说明 `.gosec.json` 与 CI/Makefile 中 gosec 排除规则的排除理由。gosec 的 JSON 配置不支持注释，因此记录在此。

## 调用方式

gosec v2.30.0 起**只接受目录（或 `./...` 形式的包模式），不再解析模块 import path**：无法按路径解析的参数只会打印 `Skipping: … Path doesn't exist`，并以状态码 0 结束。CI 以前把 `go list` 的 import path 直接喂给 gosec，实际扫描 0 个文件而步骤保持绿色（`-quiet` 又压掉了 Skipping 日志）。现在的写法：

```bash
# 把 import path 换成目录再交给 gosec
go list ./... | grep -v '/quic-go' \
  | sed -e 's#^github.com/iuboy/pollux-go$#.#' -e 's#^github\.com/iuboy/pollux-go/#./#' \
  | xargs gosec -exclude G104,G115,G304,G401,G402,G405,G501,G502,G505
```

不要加 `-quiet`：CI 与 `make gosec` 都依赖末尾的汇总行断言 `Files:` 不为 0，防止门禁再次静默空转。版本在 CI 里钉死（`@v2.30.0`），不随 `@latest` 漂移。

## 配置

```json
{
  "nosec": { "enabled": true },
  "exclude": ["G104", "G402", "G304", "G115", "G401", "G405", "G501", "G502", "G505"]
}
```

`nosec.enabled: true` 允许源码用 `#nosec` 注解对特定误报定向豁免（这是 gosec 自己的写法；`//nolint:gosec` 是 golangci-lint 的写法，gosec 不识别），每个标注都应附注释说明理由。

注意排除规则是**在命令行用 `-exclude` 传入**的，`.gosec.json` 里的 `exclude` 键在当前 gosec 版本下不生效，保留它只为与命令行保持一致的文档。

## 排除的规则

密码学库需要操作原始密钥字节、文件输入、弱遗留算法以实现互通性，gosec 针对普通应用代码的通用规则在此场景下误报较多。每类风险通过输入校验、测试向量、回归测试控制，而非依赖规则告警。

| 规则 | 含义 | 排除理由 |
|------|------|----------|
| **G104** | 未处理的错误 | 当前一方代码上 gosec 未报告任何 G104；未处理错误由 golangci-lint 的 `errcheck` 按调用点把关（仅豁免 `hash.Hash.Write` 这类不会失败的写操作，见 `.golangci.yml`） |
| **G402** | TLS `InsecureSkipVerify` / 弱 TLS 配置 | 本项目实现 TLCP/TLS 协议栈本身，受控测试中需显式设置这些项；真实客户端的证书校验由调用方负责 |
| **G304** | 文件路径遍历（`os.ReadFile(tainted)`） | 密钥/证书加载路径来自程序配置或可信输入，非外部用户可控 |
| **G115** | 整数类型转换溢出 | 密码学常量、长度字段、序列号等转换值域经协议规范约束且已校验 |
| **G401** | 弱哈希 MD5 | TLCP/证书互通层需兼容遗留格式解析；核心摘要一律用 SM3 |
| **G405** | 弱哈希 SHA1 | 同 G401，遗留证书/互通性解析需要 |
| **G501** | 弱加密导入 DES | 互通性与遗留 PEM/密钥格式解析需要 |
| **G502** | RC4 / ChaCha 黑名单误报 | 依赖链密码学包包导入触发；核心对称加密一律用 SM4-GCM/CCM |
| **G505** | SHA1/DES 区块 | 同 G401/G501，遗留互通性需要 |

## 未排除但需要知道的规则

**G103（`unsafe` 调用）没有排除**。仓库里唯一使用 `unsafe` 的文件是 `internal/memsecure/memsecure.go`，其中每一处都标注了 `#nosec` 并写明理由（防编译器优化的密钥清零），所以 G103 在当前代码上不会报告任何位置——但任何**新增**的 `unsafe` 都会被报告并让 CI 失败。

## 安全保障

排除上述通用规则不等于放弃安全管控。密码学安全性由以下机制保证：

1. **回归测试**：关键路径映射到具体的回归测试。
2. **Fuzz 测试**：
   - `tls13gm/fuzz_test.go`：握手消息解析、ClientHello 扩展、服务端 ClientHello 处理全路径、会话票解密与明文解析
   - `tlcp/fuzz_test.go`：握手消息解析、CBC/SM4-GCM 记录解密、padding 校验、SM2 密文 DER 长度
   - `quicgm/fuzz_test.go`：varint、包号重建、长/短包头解析与解密、CRYPTO 帧、头部保护
   - `smx509/fuzz_test.go`：证书解析、私钥解密

   这些目标在每次 `go test` 中以种子语料运行；夜间工作流 `.github/workflows/fuzz.yml` 对每个目标做定时长的真实 fuzz。
3. **内存安全**：`internal/memsecure` 提供密钥材料清零机制。

## 运行

```bash
make gosec   # 等价于上面「调用方式」一节，并断言扫描到的文件数不为 0
```
