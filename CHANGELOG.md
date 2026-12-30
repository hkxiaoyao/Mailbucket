# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added
- **Cloudflare Token 加密落盘**：后台配置的 Cloudflare API Token 通过主密码经 HKDF-SHA256 派生每记录独立密钥与 AES-256-GCM（`enc: "v1"`）加密保存，启动与读取自动迁移旧明文，提供 `POST /api/cloudflare/rekey` 支持主密码变更后重加密。
- **域名智能选择与统计**：持久化记录每个域名的建地址次数、收信次数与最近使用时间（`domain_stats.json`）；支持 `PUT /api/domains/platforms` 与 `PUT /api/domains/{domain}` 标记平台不可用域名；`POST /v1/accounts` 支持 `platform` 与 `strategy`（`least_used` / `round_robin` / `random`）自动选域并返回 `selection` 信息。
- **SSE 实时推送**：新增 `GET /v1/events`（含权限隔离、25s 心跳、`Last-Event-ID` 补发、连接数上限与慢消费者丢弃），收件箱改用 `EventSource` 实时刷新并保留手动刷新兜底。
- **地址级保留策略、标签与批量建址**：`POST /v1/accounts` 支持 `expires_in`（`0`/`-1` 永不过期）、`label` 与 `tags`；后台定时清理到期地址且永不过期地址不被全局清理误删；新增 `POST /v1/accounts/batch`（单次上限 100，逐项返回结果）；历史邮箱列表支持标签/置顶筛选与编辑。
- **Release 工程化与运维能力**：
  - `Dockerfile` 与 GitHub Actions 支持 `linux/amd64` + `linux/arm64` 多架构构建，打 `v*.*.*` tag 自动发布版本标签与 `latest` 镜像；
  - 新增 `GET /metrics` 管理员运行指标端点；
  - 新增定时备份配置与手动快照触发（`GET/PUT /api/backup/settings`、`POST /api/backup/run`），复用现有 `manifest.json` 校验并验证备份不含明文 Cloudflare Token；
  - 新增 `examples/python_otp.py` 与 `examples/node_otp.mjs` 标准库最小示例；
  - 新增 OpenAPI 路由双向一致性测试，确保 `baseline/openapi.yaml` 与实际注册路由零漂移。
- **域名热添加与多 Cloudflare 账号同步**：支持 `POST /api/domains` 批量热添加、多 CF 账号自动跨号查 Zone、从 CF 拉取 Zone（支持单行/批量子域前缀导入）以及一键自动写 Cloudflare TXT 验证记录。

### Fixed
- 修复 `distroless` 容器内因缺少 `dig` 导致通配 MX 检测误报失败的问题（改用纯 Go 标准库查询合成子域）。

## [0.2.0] - 2026-12-30

### Security
- 完整邮箱地址隔离与 P0/P1 安全边界加固（登录限流、删域 purge、审计日志、状态文件严格校验与快照迁移）。

---

## 发版流程（Semantic Versioning Tag）

1. 确认 `main` 上全部测试通过：`gofmt -l .` 无输出、`go vet ./...`、`go test ./...` 全绿。
2. 更新本文件 `CHANGELOG.md`，将 `[Unreleased]` 整理为 `[X.Y.Z] - YYYY-MM-DD`。
3. 提交并打语义化标签推送：
   ```bash
   git tag -a vX.Y.Z -m "Release vX.Y.Z"
   git push origin main --follow-tags
   ```
4. GitHub Actions（`.github/workflows/build.yml`）将自动执行测试、构建 `linux/amd64` 与 `linux/arm64` 多架构镜像并推送至 `ghcr.io/hkxiaoyao/mailbucket:vX.Y.Z`、`vX.Y` 与 `latest`。
