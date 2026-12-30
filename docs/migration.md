# 停写迁移、验收与回退

1. 暂停公网入口、SMTP 收信、脚本写入、定时任务和旧服务。记录当前二进制、域名、Key ID、用量、监听、历史和回调接收端去重状态。用受控的加密快照保留旧版本数据目录、原始配置、证书和 Inbucket 数据卷。先在隔离副本上演练，全程使用测试域和本地接收端。
2. 保持旧卷隔离，使用空的 data/inbucket-full。旧裸前缀桶可能混有不同域的信，To 和历史记录不能证明信封归属，限管理员离线核对。外接部署也要切换独立的新卷。旧代理配置离线保管，服务不读取。将工作树与新版 fork 分开，核对 origin 和本地改动后再迁移。
3. 使用新版二进制和标准文件名。数据目录包含 mailbucket.env 和 domains.json，备份目录须为独立的新路径，父目录仅运维账户可写。先做只读预检，再迁移。每个 JSON 上限 16 MiB，修复报告的损坏、重复键、无效版本或无效引用后重试。保留原件以便复核。

```sh
umask 077
export MAILGO_DATA_DIR="$PWD/data"
export MAILGO_BACKUP_DIR="$PWD/snapshot-before"
./mailbucket -mode preflight
./mailbucket -mode migrate
./mailbucket -mode preflight
```

4. migrate 先产生新版可恢复备份，再提交。旧子 Key 仅在内存转为摘要，保留 ID、范围、期限和旧用量关联，迁入旧发送历史。不要让旧服务继续写。manifest.json 记录版本和逐文件 SHA-256，仅能发现意外损坏。保护整个备份，包括 Webhook 密钥、待投正文和授权状态。env、审计 JSONL、归档、DKIM 和邮件卷须另行加密保管。若发现 .commit，停止服务并以原配快照重跑迁移或恢复。切勿手删标记。
5. 后续停写备份用新路径运行 `./mailbucket -mode backup`。恢复时先保留当前状态，准备独立目录及相应 mailbucket.env，切换 MAILGO_DATA_DIR，指定原快照 MAILGO_BACKUP_DIR，执行 `./mailbucket -mode restore` 和 preflight。比对文件权限、记录数、授权、撤销、历史关联、地址和游标。快照完整性拒绝记录在备份父目录 audit_events.jsonl。旧快照可能早于撤销和成功投递，恢复后对账、轮换主凭证并重新禁用或重置已撤销子 Key，防止授权复活。
6. 按 README 配置 HTTPS、TXT 和 MX。重新登录，重签旧 Token。核对 /api/wh 的 watched 和 reconfirm。旧投递日志不推断成功或监听，重新登记前先核对接收目标。首次扫描覆盖仍保留的邮件，可能重复。通过 25 接收双域同前缀标记，核对列表、计数、原文、删除隔离和重启补投。确认仅 25/443 对外后恢复服务。
7. 回退时再次停写，隔离新增卷和写入，切回配套的旧版本二进制、加密原始快照和旧卷。哈希备份不能还原旧版本明文。轮换主凭证、受影响子 Key 和 Webhook secret，重放撤销清单。旧版仍有混箱风险，保持对外隔离直至边界重新验证。

## 回调与运行限制

每个订阅、完整邮箱、事件和上游 ID 独立确认。旧待投不会转发给新 URL。仅收到 2xx 且确认落盘后跳过，失败指数退避，最长一小时。接收端按 deliveryId 幂等，校验 X-YYDS-Delivery 与正文一致。有 secret 时校验 X-YYDS-Signature 为 sha256= 加 HMAC-SHA256 的十六进制值，输入是 X-YYDS-Timestamp、点号和原始正文。拒绝过旧时间戳。轮换 secret 后更新接收端。

停机时已被上游删除且未入队的邮件不可恢复。成功索引独立于最近 200 条日志，随事件增长。监控文件大小、审计盘和队列积压，接近上限先停写并归档，不可直接清空游标。单实例内存会话、限流窗口和已读缓存会随重启重置。

## Cloudflare Token 加密落盘（`cloudflare.json` v1）

- 后台配置的 Cloudflare API Token 均以主密码（`API_KEY`）经 HKDF-SHA256 派生的每记录独立密钥与 AES-256-GCM 加密后落盘至 `data/cloudflare.json`（权限 `0600`），字段为 `"enc": "v1"`、`"token_enc"`、`"token_hint"`，不再保存明文 `"token"`；环境变量 `CLOUDFLARE_API_TOKEN` 不落盘。
- **自动迁移**：服务启动及读取 `data/cloudflare.json` 时，如发现旧版明文 `"token"` 记录，会自动加密并原子回写为 `enc: "v1"`；若迁移写入失败将直接报错，不会静默丢失 Token。
- **主密码变更**：修改 `data/mailbucket.env` 中的 `API_KEY` 后，旧密文不会解出乱码，而是明确返回解密失败（HTTP `409`）。运维可通过管理接口 `POST /api/cloudflare/rekey`（携带 `{"old_master_key": "<旧主密码>"}`）或在控制台「设置 → Cloudflare DNS 账号」点击「用原主密码重新加密」一次性重加密，也可直接「换 Token」重新录入。
- **回退说明**：若回退到不支持 `enc: "v1"` 的旧版本，需先备份并移除 `data/cloudflare.json`（旧版本无法解密 `token_enc`），随后在旧版本重新录入 Token 或改用 `CLOUDFLARE_API_TOKEN` 环境变量。

## 域名统计与平台标记（`domain_stats.json` 与 `domains.json`）

- 每个域名的建地址次数、收信次数与最近使用时间持久化在可选文件 `data/domain_stats.json`（权限 `0600`），启动时自动加载，缺失时从零初始化，不影响旧快照或历史数据。
- 域名不可用平台标记保存在 `domains.json` 的可选字段 `"blocked_platforms": {"example.com": ["chatgpt"]}` 中；旧版本会将其作为未知元数据字段忽略，回退无需手工修改文件。

## 地址级保留策略与标签（`address_meta.json` 与 `mailbox_history.json`）

- 每个地址的备注（`label`）、标签（`tags`）、自定义过期时间（`expires_at`）与永不过期标记（`never_expire`）持久化在可选文件 `data/address_meta.json`（权限 `0600`），并同步镜像至 `mailbox_history.json` 的可选字段。
- 后台定时清理到期地址时会复用现有删除流程清除上游邮箱、撤销关联 Token 与监听队列；标记为 `never_expire: true`（界面「置顶」）的地址不受全局测试清理和 TTL 淘汰影响。
- 回退到旧版本时，`address_meta.json` 不会被读取，`mailbox_history.json` 新增的可选字段会被自动忽略，无需人工转换。

## 定时备份配置（`backup_settings.json`）

- 后台「设置 → 定时备份」配置持久化在可选文件 `data/backup_settings.json`（权限 `0600`），快照目录沿用现有 `manifest.json` SHA-256 校验格式，并将加密后的 `cloudflare.json`（仅密文 `enc: "v1"`，绝不含明文 Token）与新增扩展状态存放在快照的 `extra/` 子目录中，保持核心快照可直接用于 `-mode restore`。
