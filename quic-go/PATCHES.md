# quic-go fork — patch set relative to upstream

**Upstream**: `github.com/quic-go/quic-go` v0.67.0 (commit `794f5687`)
**Fork location**: `quic-go/` at the repo root (module name preserved as
`github.com/quic-go/quic-go`, referenced via `replace` in the repo-root
`go.mod`, so internal imports need no rewriting).
**Reason for forking**: upstream has no public TLS injection point
(`internal/handshake.CryptoSetup` is internal; `crypto/tls` cipher suites are a
closed enum that panics on RFC 8998 IDs). The fork adds a GM (RFC 8998)
`CryptoSetup` implementation backed by `github.com/iuboy/pollux-go/tls13gm`
(handshake engine) + `quicgm` (packet protection). See
`docs/design/architecture.md`.

## Patch index

The fork's GM-specific code is centralized in dedicated `gm_*.go` files so the
upstream files stay as close to their original form as possible. This minimizes
`git subtree pull` conflicts on upgrade — the patched upstream files
(`interface.go`, `config.go`, `connection.go`) carry only the minimum delta
required to route into the GM hooks.

| File | Change | Phase | Status |
|------|--------|-------|--------|
| (baseline — verbatim copy of v0.60.0, since synced to v0.65.0 via `git subtree pull`: v0.62.0 → v0.64.0 → v0.65.0, then to v0.67.0 manually: see the v0.67.0 merge note) | — | P0a | ✅ done |
| `internal/handshake/gm_sealer.go` (new) | 4 sealer/opener adapters driving `tls13gm.AEAD` + SM4-ECB header mask (not reusing upstream `longHeaderSealer` — nonce-size incompatible). | P0c | ✅ done |
| `internal/handshake/gm_sealer_test.go` (new) | adapter byte-consistency / round-trip tests. | P0c | ✅ done |
| `gm_config.go` (new) | `GMHandshakeConfig` type + `copyGMConfigFields` helper; keeps `config.go`'s `populateConfig` free of GM field literals (returns to near-upstream form). | P0f | ✅ done |
| `gm_hook.go` (new) | `newGMCryptoSetup{Server,Client}Hook` — the only place the fork branches on `Config.GMSM4GCM`. `connection.go`'s two call sites collapse to a single hook call each. | P0f | ✅ done |
| `gm_hook_test.go` (new) | regression tests: hook returns `(nil,false)` when GM disabled; panics when GM enabled but config missing. | P0f | ✅ done |
| `interface.go` | `Config.GMSM4GCM` + `Config.GMHandshakeConfig` + `Config.GMOnClientSessionTicket` fields (the `GMHandshakeConfig` *type* moved to `gm_config.go`). Only the 3 struct fields remain here — Go forbids splitting a struct's fields across files. | P0d/P0f | ✅ done |
| `config.go` | `populateConfig` calls `copyGMConfigFields(cfg, config)` instead of listing the GM fields in the `&Config{...}` literal — keeps the literal byte-for-byte close to upstream. | P0e/P0f | ✅ done |
| `connection.go` | Two `NewCryptoSetup{Client,Server}` call sites now call `newGMCryptoSetup{Server,Client}Hook`; the `if conf.GMSM4GCM { ... } else { ... }` blocks were replaced by `if cs, ok := ...hook(...); ok { ... } else { upstream }`. | P0d/P0f | ✅ done |
| `internal/handshake/gm_crypto_setup.go` (new) | `GMCryptoSetup` implementing the full `CryptoSetup` interface over `tls13gm` handshakers. | P0d | ✅ done |
| `internal/handshake/gm_crypto_setup_test.go` (new) | end-to-end (no-UDP) handshake + 1-RTT cross-decrypt + transport-parameter exchange. | P0d | ✅ done |
| `internal/handshake/gm_crypto_setup.go` (v0.62.0 adaptation) | Upstream split `EventReceivedReadKeys` into `EventReceived0RTTReadKeys` / `EventReceivedHandshakeReadKeys` / `EventReceived1RTTReadKeys`; `connection.go` now keys `cryptoStreamManager.Finish` on the per-level events. `installHandshakeKeys` emits the 0-RTT event first when the server has `ClientEarlyKeys` (retry of buffered 0-RTT packets), then the Handshake event. The 1-RTT event is role-timed: the client emits it after consuming the server flight; the server defers it to after the client Finished is verified — emitting it at ClientHello time (when tls13gm's key schedule first derives the secrets) would finish the Handshake CRYPTO stream early and reject the client's Finished as a protocol violation. | v0.62.0 | ✅ done |
| `internal/handshake/gm_crypto_setup_test.go` (v0.62.0 adaptation) | Comment sync only (the new event kinds; no assertion depended on the old single event). | v0.62.0 | ✅ done |
| `internal/handshake/gm_updatable.go` (v0.64.0 adaptation) | Upstream removed `protocol.KeyUpdateInterval` (moved to a package-local `defaultKeyUpdateInterval` behind the `keyUpdateInterval` atomic). `shouldInitiateKeyUpdate` now reads `keyUpdateInterval.Load()` — which also fixes a pre-existing divergence: `SetKeyUpdateInterval` previously did not govern GM connections. | v0.64.0 | ✅ done |
| `internal/handshake/gm_updatable.go` (3rd security review) | `Open()` key-phase mismatch branch rewritten to the upstream structure: a late previous-phase packet (local update, peer not switched yet) decrypts via `prevRcvKM` WITHOUT advancing the phase — the old code rolled on every mismatch, so each late packet desynchronized the phase further until the connection died; a claimed update is trial-opened with the next-phase keys first, and the RFC 9001 §6.1 "keys updated too quickly" check runs only AFTER AEAD authentication, so a single corrupted packet with a flipped phase bit now counts toward the integrity limit instead of deterministically tearing down the connection. Also fixes `rollKeys`'s `keyPhase ^= 1` enum toggle: with the iota layout `KeyPhaseUndefined=0/KeyPhaseZero=1/KeyPhaseOne=2`, the first update produced `KeyPhaseUndefined` and `AppendShortHeader` then wrote bit 0 ("no update") forever — GM key updates had never actually worked. | 3rd review | ✅ done |
| `gm_hook.go` + `connection.go` + `server.go` + `transport.go` + `gm_config.go` (4th security review) | GM 构造错误不再 panic：hook 改返回 `(CryptoSetup, ok, error)`，`newConnection`/`newClientConnection` 增加 error 返回值——服务端 GM 构造失败按既有拒绝路径回 CONNECTION_REFUSED（单连接失败，进程存活），客户端 Dial 直接报错；`validateGMConfig` 在 Listen/Dial 构造期 fail-fast（GMSM4GCM=true 但对应视角 GMHandshakeConfig 缺失即报错）；hook 断言 QUIC v1（GM Initial keys 固定 v1 salt，见 tls13gm/quic_keys.go），非 v1 拒连。| 4th review | ✅ done |
| `connection.go` (4th security review) | `SendDatagram`/`AddPath` 的 peerParams 读纳入 `peerParamsMutex` RLock 并补 nil-check（app goroutine vs 握手参数写入的竞争；此前 `supportsDatagrams` 在参数到达前还会 nil-deref）。| 4th review | ✅ done |
| `internal/handshake/gm_crypto_setup.go` (4th security review) | `ClientSessionTicket()` 返回值与 `GMOnClientSessionTicket` 回调入参均为防御性拷贝（Close 的 Zero 不再波及调用方持有的副本）；回调移至 `stateMutex` 之外投递（每 NST 恰好一次），回调可安全调用本 CryptoSetup 的加锁方法。| 4th review | ✅ done |
| `internal/handshake/gm_updatable.go` (4th security review) | 试开路径改用常驻预构建的下一 phase 接收密钥材料（构造与每次 rollKeys 时预构建）：phase 不符的垃圾包试开失败零 HKDF/SM4 调度派生，消除每包密钥重派生的 CPU 放大面；rollKeys 提交原子化，自有派生的 QUICPacketKeys 用后即 Zero。| 4th review | ✅ done |
| `internal/handshake/gm_updatable_test.go` (new) | Four key-update scenarios: late packet after local update (prev-key echo), peer-initiated update (roll after authentication), update-too-quickly (KeyUpdateError only post-auth), corrupted packet with wrong phase bit (ErrDecryptionFailed, connection survives). The file previously had NO tests. | 3rd review | ✅ done |
| `gm_hook.go` + `internal/handshake/gm_crypto_setup.go` (3rd review P1) | `NewGMCryptoSetupServer` takes the transport-level `Allow0RTT` switch and ANDs it into the tls13gm-level `AllowEarlyData` (M9: a GM server can no longer accept 0-RTT the quic.Config forbids — the EncryptedExtensions early_data echo follows the same gate). The client emits `EventDiscard0RTTKeys` when the server rejects 0-RTT at EE or on an HRR (M10: the connection resets the 0-RTT streams / surfaces Err0RTTRejected instead of silently retransmitting at 1-RTT). `Get1RTTOpener` on the server returns ErrKeysNotYetAvailable until the client's Finished is verified (M13: restores the upstream "handshake complete ⇒ peer authenticated" invariant; early 1-RTT packets buffer and replay). `ConnectionState` now carries the negotiated ALPN protocol. | 3rd review P1 | ✅ done |
| `internal/handshake/gm_crypto_setup.go` + `interface.go` (3rd review M11/M12) | 0-RTT parameter plumbing, mirroring upstream crypto_setup.go: `StartHandshake` emits `EventRestoredTransportParameters` when the client holds BOTH 0-RTT keys and the server's transport parameters saved with the ticket (releases DialEarly's early connection; without saved params the 0-RTT keys are dropped, crypto/tls's "Not doing 0-RTT"); the server's 0-RTT admission additionally requires the ticket's saved parameters to pass `ourParams.ValidFor0RTT` (params changed ⇒ 0-RTT declined, resumption continues); `GetSessionTicket` embeds the server's marshaled parameters in the ticket (tls13gm v0x03 appData); `GMOnClientSessionTicket` delivers the server's EE parameters alongside the identity/PSK/age. | 3rd review M11/M12 | ✅ done |
| `internal/handshake/gm_crypto_setup.go` (3rd review M7) | `ChangeConnectionID` implemented (was a no-op): after a Retry, the Initial keys are re-derived from the NEW DCID per RFC 9001 §5.2 (`reinitInitialKeys` → `tls13gm.DeriveQUICInitialSecrets`), so post-Retry packets actually open. Previously every GM connection that received a Retry failed interop (both directions sealed/opened under the ORIGINAL DCID's keys). Derivation failure panics — the `CryptoSetup` interface has no error return, matching upstream's "cannot fail" invariant for a 32-byte destConnID. Test: `gm_retry_test.go`. | 3rd review M7 | ✅ done |
| `internal/handshake/gm_crypto_setup.go` + `gm_updatable.go` + `gm_sealer.go` (3rd review P2) | Low-severity batch: 0-RTT opener/sealer are now CACHED (`zeroRTTOpener/zeroRTTSealer`, dropped at every `DiscardEarlyKeys` site and on Close) — they were rebuilt per call, resetting the opener's `highestRcvdPN` every packet, so truncated packet numbers decoded against a zero baseline and 0-RTT packets failed AEAD once the peer's PN crossed a 2-byte epoch (upstream caches `zeroRTTOpener` likewise); `prevRcvKM` now expires after 3×(approximate PTO) via `prevRcvKMExpiry` started at both key-update commit points (RFC 9001 §6.1 — previously retained for the connection lifetime); `rollKeys` zeroes the superseded rolling traffic secrets, `gmUpdatableAEAD.Zero` exposed for explicit post-connection wipe (NOT auto-called from Close: the teardown path seals CONNECTION_CLOSE with the 1-RTT keys after CryptoSetup.Close); Close wipes the harvested resumption PSK/identity; `gmLongOpener` enforces the AEAD integrity limit (RFC 9001 §6.6) instead of an unbounded pre-1-RTT decryption oracle; `NextEvent` clears the popped slot so flight bytes stop pinning memory. | 3rd review P2 | ✅ done |
| `connection.go` + `streams_map.go` (0-RTT data race, quic-go#4303) | **Divergence in upstream core files** (beyond the usual hook sites): `peerParams` now carries a dedicated `sync.RWMutex` — app-goroutine readers (0-RTT stream creation via `newFlowController`, `ConnectionState`) read under RLock while the connection goroutine writes in `restoreTransportParameters`/`handleTransportParameters`; `streamsMap.supportsResetStreamAt` became `atomic.Bool` (read by stream-creation closures on app goroutines, written by `HandleTransportParameters`). Upstream v0.64.0 accesses both unsynchronized — the race is quic-go#4303, still open upstream; the fork's GM 0-RTT event timing made it fire deterministically under Go 1.26.9's race detector in CI (v0.5.1 main CI run). Conn-goroutine-only readers (`applyTransportParameters`, `maxPacketSize`, the `ValidForUpdate` check) deliberately stay lock-free. Expect an upstream fix to conflict here — prefer upstream's synchronization if it lands. **Superseded in the v0.67.0 merge** (see the v0.67.0 merge note): upstream fixed the race by making `peerParams` an `atomic.Pointer`, and routed `supportsResetStreamAt` through the `streamSender` interface — both fork deltas were dropped. | 3rd review follow-up | ✅ superseded by upstream |
| `config.go` (v0.64.0 merge note) | Upstream dropped the `initialPacketSize` normalization block from `populateConfig` (InitialPacketSize fallback moved to the connection layer) and kept a direct `return &Config{...}`; the merge kept the fork's `cfg := / copyGMConfigFields / return cfg` wrapper over upstream's new literal body. | v0.64.0 | ✅ done |
| `config.go` (v0.65.0 merge note) | Merge re-run with the correct three-way base (upstream `v0.64.0` tag) via `git merge-file` — the subtree squash merge-base (previous squash) is always one version stale, so a plain `git subtree pull` conflicts on every file the upstream touched since; ours-side files equal to `v0.64.0` were resolved to upstream wholesale, and the fork deltas (config wrapper, `interface.go` GM fields, `connection.go` peerParamsMutex + hooks, `streams_map.go` atomic, `config_test.go` GM field registration) were replayed cleanly (zero conflicts with the correct base). Upstream v0.65.0 moved `integrationtests/tools/israce` → `internal/israce` and deleted `http3/qlog/qlog_dir*`; `go.mod`/`go.sum` re-tidied with the fork's `pollux-go` require + replace block intact. | v0.65.0 | ✅ done |
| `internal/handshake/gm_crypto_setup.go` (2026-11 review, T15) | **0-RTT admission order**: `NewGMCryptoSetupServer` wraps the caller's `EarlyDataAcceptor` so the ticket's saved transport parameters are checked *before* the acceptor runs. The acceptor quicgm installs records the attempt in the anti-replay cache, which makes the ticket single-use; an attempt whose saved parameters no longer admit 0-RTT is now refused without spending it. Test: `gm_0rtt_order_test.go`. | 2026-11 review | ✅ done |
| `gm_hook.go` + `connection.go` + `internal/handshake/gm_updatable.go` (2026-11 review, T24) | **Key-phase retention follows the connection's RTT.** The previous key phase's receive keys are kept for 3 × PTO (RFC 9001 §6.1); a fixed 1s used to stand in for the PTO — longer than needed on fast paths and too short on a path with a PTO above 333ms. The two hooks take the connection's `rttStats` (one more argument at each `connection.go` call site) and hand them to the GM setup through `GMCryptoSetup.SetRTTStats`. Tests: `gm_keydrop_rtt_test.go`. | 2026-11 review | ✅ done |
| `internal/handshake/gm_crypto_setup.go` (2026-11 review, T24) | **Missing transport parameters fail the handshake** with `TRANSPORT_PARAMETER_ERROR` (RFC 9001 §7.4), on both sides. It used to complete without them; the connection's `peerParams` then stayed nil and `newFlowController` dereferenced it as soon as the application opened a stream. Test: `gm_missing_tp_test.go`. | 2026-11 review | ✅ done |
| `internal/handshake/gm_updatable.go` (2026-12 review, header protection) | **The header protection keys no longer roll.** `gmUpdatableAEAD` took its header protection key from the current phase's key material, so a key update changed it on the initiating endpoint only. The peer could then neither read the key phase bit to recognise the update nor parse the packet number: packets were dropped in both directions (`payload_decrypt_error`) until the idle timeout. The endpoint sending most of the traffic reaches the update threshold first, so a bulk sender hit this at the first interval-based update (100k packets); a connection survived only when both ends happened to update at the same moment. The keys are now fixed at construction, as RFC 9001 §5.4 requires (upstream `updatableAEAD` never touches its header protectors either). Tests: `gm_updatable_test.go` (header-protection round trips across updates — the earlier tests passed the key phase to `Open` by hand and never protected a header) and `integrationtests/self/gm_key_update_test.go` (the first test in this repository that runs a GM connection on a socket). | 2026-12 review | ✅ done |
| `internal/handshake/gm_crypto_setup.go` (2026-12 review, handshake reassembly) | **Handshake messages are reassembled across CRYPTO frames.** `HandleMessage` handed the bytes of each CRYPTO frame straight to `tls13gm.ReadHandshakeMessage`, which parses whole messages only. QUIC may cut a message anywhere, and RFC 9001 §4.1 leaves the buffering to the TLS implementation (upstream: crypto/tls). A client sending an SNI — required whenever certificates are verified, and quic-go splits the ClientHello there on purpose — could therefore never connect, and no client could once the server's flight outgrew a packet (a certificate of about 1 KiB or more). Whole messages are now consumed and the leftover is kept per encryption level in `partialHandshake`: always a copy, since HandleMessage's contract gives no promise that the caller's slice outlives the call, and released when the level is dropped or the connection closes. It relies on `tls13gm.ErrIncompleteHandshakeMessage` (added in the parent module): a length above the per-type limit is rejected on its 4-byte header, so such a body is never buffered, and the crypto streams hold at most 16 KiB per level anyway. Tests: `gm_fragment_test.go` (every message delivered in 1–7 byte pieces through a full handshake; reassembly bounds) and `integrationtests/self/gm_handshake_test.go` (verified SNI handshake; a 10 KiB certificate arriving in nine Handshake packets). | 2026-12 review | ✅ done |
| (v0.67.0 merge note) | Sync v0.65.0 → v0.67.0 (248 upstream commits, 288 upstream-changed files; 247 releases skipped: none — v0.66.0 + v0.67.0 taken in one pass). Method: upstream-side wholesale for all files the fork never diverged on (verified via `git diff v0.65.0-tree vs HEAD:quic-go`), per-file three-way (`git merge-file`, base = upstream `v0.65.0`) for the 12 overlap files; `connection.go`, `interface.go`, `server.go`, `transport.go` + the four test files were then re-done as upstream-wholesale + delta reapply to avoid silent mis-merges. **Pitfall for future upgrades:** `git diff --name-only` (rename detection on by default) and `--diff-filter=D` do NOT list rename-away old paths — 15 stale files (e.g. `sys_conn_oob.go` → split/renamed) survived the first pass and broke the build with undefined symbols; compute deletions with `--no-renames`. Upstream changes absorbed: `LongHeaderOpener`/`ShortHeaderOpener` lost `DecodePacketNumber` (packet-number decoding moved into `packetUnpacker`, per-level largest-PN tracking); the AEAD integrity limit was reworked (#6340/#6341 — each long-header key counts its own `InvalidPacketLimitLongHeader` budget, the 1-RTT limit derives from `cipherSuite.IntegrityLimit()` minus 4× that); `peerParams` became `atomic.Pointer` — upstream fixed #4303, so the fork's `peerParamsMutex` and the `streams_map.go` `supportsResetStreamAt` atomicization were DROPPED per the "prefer upstream's synchronization" ruling recorded with that row; the crypto-stream rework (#6495/#6488/#6489) moved `cryptoStreamManager` construction into `preSetup` and changed `newPacketPacker`'s signature. GM adaptations: `gm_sealer.go`/`gm_updatable.go` dropped `DecodePacketNumber`/`highestRcvdPN` and adopted the new limit scheme (`gmIntegrityLimit` = 2^52 for SM4-GCM, AES-class); the hook call sites and the `(*wrappedConn, error)` constructor signatures (upstream still returns a single value) were reapplied; `NewCryptoSetupServer/Client` signatures are unchanged upstream, so `gm_hook.go` needed no edits. Tests: `gm_p2_low_test.go` B1 reworked (the cache's rationale is now zero repeated key derivation, not the PN baseline) and its B6 limit updated; `gm_updatable_test.go`'s `openGMShortHeader` mirrors the unpacker's decode. Fork module `go build`/`go vet`/`go test -race ./...` green; root `./quic` `./quicgm` `./test/...` (incl. GM socket integration) green; `go.mod` untouched (fork deps all ≥ upstream's), `go.sum` re-tidied. | v0.67.0 | ✅ done |

Note: `internal/handshake/crypto_setup.go` is **not** modified — the GM branch
lives in `connection.go` (the call sites), not inside the `cryptoSetup` struct.
As of P0f the call sites delegate to `gm_hook.go`; since the v0.67.0 merge
(upstream fixed #4303 with an atomic `peerParams`, see the merge note) the
upstream files the fork touches are
`interface.go` (3 struct fields), `config.go` (1 function call), and
`connection.go` (hook calls + the `(*wrappedConn, error)` constructor
signatures) — plus `server.go`/`transport.go` (validateGMConfig + error
propagation), `config_test.go`/`connection_test.go`/`server_test.go`/
`transport_test.go`/`go.mod`/`go.sum` test-and-build adaptations, all listed
in the patch index above.

v0.61.0→v0.62.0 merge note: the v0.60.0→v0.61.0 sync had been done by manual
copy, so this subtree pull's merge base still reflected v0.60.0 — files the
fork had never touched (workflows, framer, send_stream, capsule, …) showed
content conflicts that were resolved by verifying `git diff v0.61.0:<path>
HEAD:quic-go/<path>` was empty and taking the upstream side. From this commit
on the subtree merge base is correct, so future pulls conflict only where the
fork actually diverges.

## Upgrade procedure

The fork is a git subtree, so upstream upgrades merge normally (conflicts in the
patched files are visible to git, unlike the old vendored-copy approach).
In practice the manual three-way procedure (used for v0.65.0 and v0.67.0) is
more reliable than a plain `git subtree pull`, because the squash merge-base is
always one version stale; it looks like:

```bash
# one-time: register the upstream remote (kept in .git/config, not committed)
git remote add quic-go-upstream https://github.com/quic-go/quic-go.git
git config remote.quic-go-upstream.tagOpt --no-tags   # per-clone tag safety

# fetch the previously-synced tag (merge base) and the new tag — explicit
# refspecs + --no-tags so no upstream tag ever becomes a local tag
git -c http.version=HTTP/1.1 fetch --no-tags quic-go-upstream \
    refs/tags/<base-tag>:refs/remotes/quic-go-upstream/<base-tag> \
    refs/tags/<new-tag>:refs/remotes/quic-go-upstream/<new-tag>

# files upstream changed but the fork never diverged on: take upstream
# wholesale. Compute BOTH sides with --no-renames — rename detection hides
# rename-away old paths, which then survive as stale files and break the build
git diff --name-only --no-renames \
    refs/remotes/quic-go-upstream/<base-tag> refs/remotes/quic-go-upstream/<new-tag>

# fork-diverged ∩ upstream-changed: per-file three-way merge
git show refs/remotes/quic-go-upstream/<base-tag>:<file> > /tmp/base
git show refs/remotes/quic-go-upstream/<new-tag>:<file> > /tmp/theirs
git merge-file -L ours -L base -L upstream quic-go/<file> /tmp/base /tmp/theirs
# for the hook/signature files, upstream-wholesale + delta reapply is safer
# than merge-file (silent mis-merges); enumerate the delta with
# git diff <base-tag>:<file> HEAD:quic-go/<file> first
```

Then re-tidy, and run the verification below. If a plain `git subtree pull` is
attempted anyway, expect it to conflict on every file the upstream touched
since the last squash, and fall back to the manual procedure.

The upstream module name is unchanged, so the repo-root `go.mod` `replace`
needs no edit unless the upstream tag in `require` should be bumped for
clarity (as done for v0.67.0).

```bash
go build ./... && go test ./quic/ ./quicgm/ ./test/...
(cd quic-go && go build ./... && go vet ./... && go test -race ./...)
```

After a merge that changes what the fork's tests need:

```bash
(cd quic-go && go mod tidy && go test -race ./...)   # own module: `./...` from the repo root skips it
go test ./quic/ ./quicgm/ ./test/...
```

**Never fetch upstream tags into this repository.** Release tags here are
`v0.1.<patch>-<rev>`, and the Release workflow starts on any `v*` tag pushed.
An upstream tag such as `v0.66.0` fetched into the local repository would ride
along with the next `git push --tags` and create a bogus release. The command
above is safe — `git subtree pull` fetches the tag to `FETCH_HEAD` only — but a
bare `git fetch quic-go-upstream` is not: it follows every upstream tag
reachable from the fetched branch into local tags (checked with git 2.56). The
setting below switches that off; apply it once per clone:

```bash
git config remote.quic-go-upstream.tagOpt --no-tags
git tag -l 'v0.[6-9]*'   # must print nothing: release tags here are always v0.1.x-y
```

If upstream tags did leak, delete them locally — `git tag -d` only, never
`git fetch --prune-tags`, which would delete this repository's own release
tags (they do not exist upstream).
