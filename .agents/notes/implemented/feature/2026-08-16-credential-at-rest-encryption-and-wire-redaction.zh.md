# Agent Note：凭据静态加密与 fail-closed 的线上脱敏

Status: implemented

[English](2026-08-16-credential-at-rest-encryption-and-wire-redaction.md) | 中文

## 问题

三处安全缺口：

1. `settings` 脱敏为 fail-open：藏在 union/intersect 成员或 `transform`/`lazy` 包装内的 `role('secret')` 字段会原样跨线，且不记录遗漏。
2. API 网关把原始 `String(error)` 文本回显到每个错误响应（`err()`），泄露绝对路径、provider URL 与密钥形态的 token；`host.describe` 版本号写死 `'0.0.1'`。
3. 凭据在 `$DSH_HOME/.credentials.yaml` 明文存储；Windows 上 0600 权限不像 POSIX 那样可强制。

## 决策

- **`dsh-settings/redact` fail-closed**：walker 解包 `transform`/`lazy`（其内的 secret 仍被剥离）、处理 `tuple`、放行无 secret 的 union/intersect（覆盖以 union 实现的 schemastery 类型如 `date`），当 secret 声明在 union/intersect 成员内或遇到未知节点类型时抛 `RedactionError`——绝不放行未脱敏值。
- **`dsh-host-apiproxy` 在 `err()` 出口统一脱敏**：`redactForWire` 剥离 Windows/POSIX 绝对路径（`<path>`）、URL 凭据/query（`<url>`）、密钥形态 token（`<secret>`）与控制字符并截断长度；`sanitizeErrorPayload` 作用于 `message` 与散文型 details 字段，保留 `path`/`sessionId` 等功能字段。`host.describe` 版本改为读取 apiproxy 包清单的真实版本。
- **`dsh-credentials-local` Windows 静态加密**：新增 `dpapi.ts`（懒加载 koffi，用当前用户 DPAPI 密钥 `CryptProtectData` 包装），存储为 `enc:dpapi:<base64>`，内存快照保持明文；`encryptAtRest` 配置（默认 Windows true、其余 false）控制行为；旧明文文档在加载时一次性迁移（fire-and-forget，绝不在写锁内 await 队列任务以免死锁）；非 Windows 平台遇到前缀值 fail loud。

## 考虑过的替代方案

**同步两份 `encodeSegment` 镜像而非共享**：spill 后端有意与 JSONL 存储后端解耦（已用 `jscpd:ignore` 记录），源码层面不改动；产物中过期的 typert-hash 残留由 `pnpm run clean` 治理。

**全平台无条件加密**：否决——POSIX 的 owner-only 0600 模式已是强制边界，DPAPI 在那里只会增加原生依赖而无额外保护。

## 后果

- 线上错误消息不再携带部署内部信息（路径/URL/token），同时保持可读；日志保留原文。
- 在 union/intersect 成员内建模 secret 的 settings schema 必须改为 object/array/dict 容器，否则脱敏器抛错——按设计 fail-closed。
- Windows 用户凭据文件在首次启动后变为用户绑定的密文，裸拷文件不再携带明文。
- `dsh-credentials-local` 新增 `koffi` 依赖（懒加载）与 `encryptAtRest` 配置；既有测试以关闭状态启动保持明文语义，新增 `dpapi.spec.ts` 覆盖加密路径（Windows 门控）。
