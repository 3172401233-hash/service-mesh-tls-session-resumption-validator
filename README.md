# service-mesh-tls-session-resumption-validator

后端证书切换后，代理仍复用旧 TLS 会话票据（Session Ticket），把连接恢复到了旧实例。
本项目用 **Node.js 24.16.0 离线模拟** 每次 TLS 握手的会话恢复判定：输入 session ID、
ticket、SNI、证书指纹、后端实例、ALPN、连接池和切换事件，计算该次握手能否复用，
并输出错误复用标记、应关闭连接和恢复动作。

## 重要：不建立真实 TLS 连接

本项目**完全不发起真实 TLS/TCP 连接**，也不加载真实证书：

- 不引用 `node:tls`、`node:net`、`node:https`，不调用 `tls.connect` / `net.connect` / `TLSSocket`。
- 证书以指纹字符串（如 `sha256:cert-new-bbbb`）表示，ticket / session ID 为普通字符串。
- 全部逻辑是纯内存数据结构 + 确定性模拟时间（毫秒时间戳由输入 `at` 给出）。
- `test/pool-simulator.test.js` 内置守护测试，扫描 `src/` 中禁止出现的真实网络 API。

## 输入字段

每次握手（`handshake`）输入：

| 字段 | 含义 |
| --- | --- |
| `at` | 模拟时间戳（毫秒），用于票据过期与切换事件先后判断 |
| `poolId` | 所属连接池标识 |
| `sni` | 本次握手的 Server Name Indication |
| `alpn` | 本次握手的 ALPN 协议（如 `h2`） |
| `certFingerprint` | 当前后端证书指纹 |
| `backendInstance` | 当前后端实例标识 |
| `ticket` / `sessionId` | 客户端出示的会话票据 / 会话 ID（可选） |

缓存会话（`session`）额外包含 `issuedAt`、`expiresAt`、`state`（`active`/`closed`）、
原始绑定的 SNI/ALPN/证书/实例；切换事件（`switchEvents`）包含 `type`
（`CERT_ROTATION` / `BACKEND_MIGRATION`）、发生时间和作用范围（池 / SNI）。

## 判定规则（按顺序累计违规）

1. 无缓存会话 → 完整握手并签发新票据。
2. 会话已被连接池关闭 → 禁止恢复。
3. `at > expiresAt` → 票据过期（`TICKET_EXPIRED`）。
4. SNI 与原会话不一致 → `SNI_MISMATCH`，禁止跨 SNI 恢复。
5. ALPN 与原会话不一致 → `ALPN_MISMATCH`。
6. 证书指纹不一致 → `CERT_ROTATED`，旧票据绑定旧证书。
7. 后端实例不一致 → `BACKEND_MIGRATED`。
8. 存在签发之后、当前握手之前且范围匹配的切换事件 → `LATE_RESUME_AFTER_SWITCH`（旧会话晚恢复）。

当仅存在证书/实例/切换类违规，而票据未过期且 SNI/ALPN 一致时，标记
`errorReuse: true`——即“朴素代理”会错误复用、本验证器必须拒绝的场景。

## 输出

每次握手输出判定对象：

- `decision`：`RESUME` / `REJECT` / `FULL_HANDSHAKE`，以及等价布尔值 `canResume`。
- `reason` / `violations`：首要原因与全部违规列表，附中文 `message`。
- `errorReuse`：是否属于会被朴素代理错误复用的旧票据。
- `shouldClose`：是否应关闭当前连接（所有 `REJECT` 均为 `true`）。
- `action`：`reuse-ticket`、`reuse-session-id`、`close-connection`、`full-handshake`。
- `recoveryAction`：拒绝后的恢复动作，固定为 `full-handshake-and-reissue`
  （关闭旧连接 → 与新证书/新实例完整握手 → 重新签发 ticket）。
- `matchedSwitchEvents`：命中的切换事件列表。

## 覆盖场景

- 证书切换：切换事件关闭受影响连接，旧票据晚恢复被拒绝并重新签票。
- 后端迁移：旧实例连接排空，迁移后旧票据必须完整握手。
- SNI / ALPN 不同：跨 SNI、跨协议恢复被拒绝。
- 票据过期：过期 ticket 拒绝复用。
- 连接池迁移：`drainPool` 清空缓存后回到完整握手。
- 票据重用：同证书/同实例下 ticket、session ID 正常恢复。
- 朴素代理对照（`naive: true`）：复现“忽略切换事件、错误复用旧票据连回旧实例”的事故。

## 运行

```bash
node --test            # 运行全部测试（Node.js 24.16.0，内置 test runner，零依赖）
node src/index.js      # 人类可读的离线验证报告
node src/index.js --json
```

## 目录结构

```
src/
  validator.js       # 纯函数判定核心：evaluateHandshake / eventAffectsSession
  pool-simulator.js  # 连接池与 TLS 会话缓存模拟器（签发、查询、切换、排空）
  index.js           # 确定性时间线演示入口
test/
  validator.test.js       # 判定规则单元测试
  pool-simulator.test.js  # 证书切换/池迁移/票据重用 + 无真实连接守护测试
```
