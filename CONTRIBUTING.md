# 贡献指南

感谢你对 pollux-go 的贡献意愿。本文档描述分支模型、提交流程与代码门禁。
开发前请先阅读 [架构与设计](docs/design/architecture.md) 了解项目定位与包职责。

## 分支模型

pollux-go 采用 **dev → main 的 squash-merge 工作流**：

| 分支 | 角色 | 历史 | 保护 |
|------|------|------|------|
| `dev` | **工作主线**，所有开发在此进行 | 保留完整细粒度历史（每个提交独立可追溯） | 无保护，可自由 push / force-push |
| `main` | **发布主干**，只接收稳定的压缩提交 | 线性，每个提交对应一次 dev→main 合并 | 受保护（见下） |

```
dev (工作主线，完整历史)
  │  攒一批有意义的变更后
  │  开 PR: dev → main
  │  CI 通过后 squash merge
  ▼
main (线性，每个提交 = 一个 PR)
```

### dev 分支

- 所有功能开发、修复、重构都在 `dev` 上进行。
- 保留全部提交历史，包括中间态、迭代修复、实验性提交——这是 dev 的设计目的。
- 无分支保护，维护者可自由 push 或 force-push（如压缩历史）。
- 提交信息应清晰描述改动，但不需要每个提交都完美（合并到 main 时会被压缩）。

### main 分支

- **只通过 PR squash-merge 接收变更**，不直接 push。
- 分支保护规则（GitHub 仓库设置）：
  - 强制 CI 通过（`Build & Test` + `Lint & Security` 两个 status check）
  - 强制线性历史（`required_linear_history`）
  - 禁止 force-push
  - `enforce_admins`：规则对管理员同样生效
- 每个提交的标题取 PR 标题，正文取 PR 描述。

## 提交流程

### 日常开发（在 dev 上）

```bash
git checkout dev
git pull                          # 同步最新
# ... 编码、测试 ...
git add -A
git commit -m "fix(smx509): 修复证书链验证遗漏中间证书"
git push origin dev
```

提交信息格式（Conventional Commits）：

```
<type>(<scope>): <description>
```

常用 type：`feat`（新功能）、`fix`（修复）、`docs`（文档）、`refactor`（重构）、
`test`（测试）、`chore`（工程）、`style`（格式）、`perf`（性能）、
`build`（构建/依赖）、`ci`（CI 配置）、`security`（安全修复）。

scope 用包名或模块名（如 `smx509`、`tls13gm`、`quicgm`、`tlcp`）。

### 合并到 main（按批次）

main 是发布快照线，只从 dev 快进（`--ff-only`），无独立开发、不经 PR：

```bash
# 确保 dev 已推送且 CI 全绿后：
git checkout main
git merge --ff-only dev
git push origin main
```

merge 若被拒绝（非 fast-forward），说明 main 出现了 dev 之外的提交——分支
保护与流程刻意禁止这种状态，应排查该提交而非强行合并。dev push 的 CI 中有
一个只报告不阻断的 "API diff (report only)" job：它把 dev 相对 main 的导出
API 变化贴在 job 摘要里。破坏性变更按策略是允许的，但必须逐条写进
CHANGELOG——那份摘要就是清单的来源。

### 发版（打 tag）

dev CI 全绿后，在 dev 的定版 commit 上打标签触发 release（release job 已并入
ci.yml，`needs` 保证标签 CI 重跑全部检查后才出 Release）：

```bash
# 1. CHANGELOG 定版：把「Unreleased」节标题改为 `## [0.1.x-<rev>] - 日期`
#    （patch 递增、rev 复位 0；同 patch 热修递增 rev），提交并推送 dev，
#    等 dev push 的 CI 全绿
# 2. 在该定版 commit 上打标签
git tag -a v0.1.X-<rev> -m "v0.1.X-<rev>: 简要说明"
git push origin v0.1.X-<rev>
# 3. 标签 CI 中 release job 先校验 CHANGELOG 定版节与标签一致（未定版
#    打标签直接失败），全绿后出 Release；随后 main --ff-only 快进到该
#    commit（见上节）
```

只推送这一个 tag（如上），不要 `git push --tags`：workflow 匹配所有 `v*`，
而上游 quic-go 的 tag（如 `v0.66.0`）一旦被 `git fetch` 带进本仓库，就会随
`--tags` 一起推上去——release job 的定版校验会拦下它（不出 bogus release），
但仍是一趟无效 CI。预防措施见 `quic-go/PATCHES.md` 的「Upgrade procedure」。

### 版本与破坏性策略

自 2026-11-07 世系重置起，库版本自 `v0.1.0-0` 重新起算（旧世系
v0.1.0–v0.5.2 / v0.61.0–v0.64.0 标签已移除，CHANGELOG 保留历史条目）：

- 版本号恒为 `v0.1.<patch>-<rev>`，只有 patch 与 rev 递增；quic-go 跟随
  版本记 PATCHES.md，不映射进本库版本号。
- **默认进行破坏性变更，无兼容要求**：除非维护者明确要求保持兼容，API
  破坏性调整不做兼容别名、不做迁移期、不升 minor——调用方随版本更新
  同步修正。
- 分支与发版流程（2027-01-01 起）：日常开发只在 `dev` 提交推送（push 即全量
  CI 检查线）→ CI 全绿后 CHANGELOG 定版（定版节标题 `## [0.1.x-<rev>] - 日
  期`，与标签强校验）→ 在 dev 定版 commit 打 `v0.1.x-<rev>` 标签 → 标签 CI
  出 Release → `git merge --ff-only dev` 进 `main`（发布快照线，仅快进、无
  独立开发）；`dev` 完整保留，永不删除/重置。热修走同一流程（rev 递增），
  不设独立 hotfix 分支。
- 目标版本号已被占用即视为重复：rev 向后延续至下一个未占用值
  （`v0.1.2-x` → `v0.1.2-x+1` …），已发布版本号永不重用或覆盖。
- **下游必须显式固定版本**：`v0.1.<patch>-<rev>` 是 SemVer 预发布版本，且排在
  旧世系之下，而模块代理仍缓存着旧世系（tag 删除不影响已缓存的版本）。实测
  `go get github.com/iuboy/pollux-go@latest` 与 `go get -u` 都解析到旧的
  `v0.5.2`。发版说明里要写明完整的版本号。

## 已知待办

来源是 2026-11 的[全面分析与整改方案](docs/review/2026-11-23-remediation-plan.md)，
那里有每一项的来龙去脉；这里只列仍未关闭的：

- **Route C（`quicgm`）的发布形态**：依赖的 quic-go fork 尚未发布为独立模块。
  "独立 fork + 下游 `replace`" 模型已验证可行（2026-11-26：下游模块自带
  `replace github.com/quic-go/quic-go => <fork checkout>`，编译与完整 QUIC GM
  回环——握手 + 1-RTT 流回显——均通过）。剩余工作：把 fork 发布出去（或文档化
  下游自行 checkout 的步骤）；fork 并入主模块的方案已评估并放弃（升级上游代价过高）。
- **TLCP**：与 Tongsuo/BabaSSL 的 NTLS 互通已验证（握手 + 应用数据回显，双向 × 4 国密套件，
  2026-11-27，见互通矩阵）；整体仍为实验状态，未经过第三方安全审计。
- **gmsm 的 CBC-MAC 多段 `Write` 缺陷**（v0.45.7 实测仍在，2027-01-01：任何分段的结果都与一次性
  计算不同）：`sm4.CMAC` 因此整段缓冲后再算。确认方式：直接探测 gmsm `cbcmac.NewCMAC` 多段
  `Write` 与一次性的结果是否一致（`go test ./sm4 -run CMAC` 只覆盖本仓库的缓冲包装，测不出
  上游缺陷）；修好了就可以换回真正的流式实现。

## 代码门禁

所有 PR 必须通过以下检查（定义在 `.github/workflows/ci.yml`）：

### Build & Test

```bash
go mod tidy -diff && (cd quic-go && go mod tidy -diff)   # go.mod / go.sum 一致性（有输出即失败）
go build ./...
go vet ./...
go test -race -tags=integration ./...
```

- `go mod tidy -diff`：根模块与 vendored 的 `quic-go/` 各自检查。两者的 go.mod 通过
  `replace` 互相引用，根模块升级依赖后必须在 `quic-go/` 重跑 tidy。
- `-race`：所有测试启用竞争检测。
- `-tags=integration`：包含集成测试（真实 socket、跨包流程）。需要 Tongsuo
  二进制的互通测试在 CI 上通过 `t.Skip` 跳过，本地可通过 `make test-integration` 运行。

### Lint & Security

```bash
# gofmt 漂移检查（排除 vendored quic-go/）
gofmt -l . | grep -v '^quic-go/'

# gosec 安全扫描（排除已审计规则，排除 quic-go/）——等价于 make gosec。
# 必须传目录而不是 go list 的 import path：gosec v2.30.0 起对无法按路径解析的
# 参数只打印 Skipping 并以 0 退出，import path 形式实际扫描 0 个文件。
go list ./... | grep -v '/quic-go' \
  | sed -e 's#^github.com/iuboy/pollux-go$#.#' -e 's#^github\.com/iuboy/pollux-go/#./#' \
  | xargs gosec -exclude G104,G115,G304,G401,G402,G405,G501,G502,G505

# staticcheck 正确性检查（仅 SA，排除 SA1019，排除 quic-go/）
go list ./... | grep -v '/quic-go' | xargs staticcheck -checks 'SA*,-SA1019'

# golangci-lint（版本以 .github/workflows/ci.yml 钉死的为准）
golangci-lint run ./...
```

- **gosec 排除规则**的逐条理由见 [Makefile](Makefile) 头注释与
  [gosec 配置](docs/security/gosec-configuration.md)。CI 与 Makefile 都会在扫描
  结束后断言 `Files:` 不为 0，防止门禁静默空转。
- **SA1019 排除**：SM2 是非 NIST 曲线，`crypto/ecdh` 不支持，只能用被弃用的
  `elliptic`/`ecdsa` API。
- **SA1019 的唯一门禁是 golangci-lint**：上面的独立 staticcheck 步骤整体排除了
  SA1019，golangci-lint 则启用它并只按路径豁免 `sm2/` 与测试文件。
- **quic-go/ 排除**：vendored 的上游 fork（见 `quic-go/PATCHES.md`），
  其代码不在 pollux-go 的维护范围内。

### 本地预检

提交前建议本地跑一遍等价检查：

```bash
make fmt-check                              # gofmt 漂移
make vet                                    # go vet
make gosec                                  # 安全扫描
staticcheck -checks 'SA*,-SA1019' $(go list ./... | grep -v '/quic-go')
golangci-lint run ./...                     # 版本与 ci.yml 钉死的一致
go mod tidy -diff && (cd quic-go && go mod tidy -diff)
make test                                   # 根模块完整测试
(cd quic-go && go test -race ./...)         # fork 是独立模块，./... 不含它
```

或一步到位：

```bash
make fmt-check && make vet && make gosec && make test
```

## 本地开发

### 环境要求

- **Go 1.27.5**：`go.mod` 的 `go` 指令是下限，也是 CI 实际使用的版本
  （`go-version-file`）。本机装了更新的 Go 也能直接构建；要复现 CI 的结论
  （尤其是 govulncheck 和 golangci-lint），用 `GOTOOLCHAIN=go1.27.5 go ...`。
- 可选：[Tongsuo](https://github.com/Tongsuo-Project/Tongsuo) 二进制
  （用于 RFC 8998 互通测试，默认路径 `/opt/local/tongsuo`）

### 常用 make target

| Target | 用途 |
|--------|------|
| `make build` | 编译所有包 |
| `make test` | 全部测试（含集成，启用 race） |
| `make test-unit` | 仅单元测试 |
| `make test-integration` | 集成测试（需 Tongsuo） |
| `make cover-html` | HTML 覆盖率报告 |
| `make fmt` | 格式化所有源码 |
| `make fmt-check` | 检查格式漂移（CI 门禁） |
| `make vet` | go vet |
| `make gosec` | 安全扫描 |
| `make doc` | 本地预览包文档（pkgsite） |

### vendored quic-go

`quic-go/` 是 vendored 的上游 fork（Route C 的 GM QUIC 基础），通过 `go.mod`
的 `replace` 指令指向本地目录。其 `gm_*` 文件是 pollux-go 的 GM 补丁，其余为
上游代码。升级 quic-go 遵循 subtree 流程，详见 `quic-go/PATCHES.md`。

**不要**在 CI/lint 中修改 quic-go/ 的排除规则——上游代码不在本项目维护范围内。

## 安全相关贡献

涉及密码学、证书验证、握手协议的改动需特别谨慎：

- **修改任何 crypto 路径前**，评估影响范围（调用方、协议合规性）。
- **密钥材料清零**遵循 [内存与密钥管理](docs/security/memory-management.md) 的约定。
- **新增 unsafe 调用**需要充分理由。G103 没有被排除：`internal/memsecure` 里现有的
  5 处 `unsafe` 逐处标注了 `#nosec` 并写明理由，所以任何新增的 `unsafe` 都会被
  gosec 报告并让 CI 失败。
- 安全修复的 PR 标题用 `fix(security): ...`，描述中说明威胁模型与修复原理。

## License

提交即表示你同意以 [MIT License](LICENSE) 发布你的贡献。
