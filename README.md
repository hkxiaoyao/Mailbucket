# Mailbucket 个人版

[hkxiaoyao/Mailbucket](https://github.com/hkxiaoyao/Mailbucket) 为 Inbucket 提供临时邮箱、收件控制台、历史归档和 Webhook。单机单写，默认仅收信。升级前先读[迁移与恢复](docs/migration.md)。[English](README.en.md) · [API](baseline/openapi.yaml) · [安全边界](SECURITY.md)

## 全新部署

准备 Docker Compose、Git、OpenSSL、已签发证书的 HTTPS 入口和自己的 DNS 域名。公网只放行收信 TCP 25 和 HTTPS TCP 443，包括 IPv6。安装脚本会启动服务，验证完成前保持公网入口关闭。

```bash
git clone https://github.com/hkxiaoyao/Mailbucket.git
cd Mailbucket
# 检查脚本后，在目标机新目录安装
sudo bash deploy/install.sh all --dir /opt/mailbucket
```

完整模式采用 [Compose](compose.yaml) 构建本地镜像。发布目标为 `ghcr.io/hkxiaoyao/mailbucket`。安装器只对来源一致、工作树干净的副本快进更新。首次生成的 `data/mailbucket.env` 仅限服务账户读取。用安全通道取得主凭证，不要打印到日志。修改目标目录 `data/domains.json` 的 domains 和 enabled，保持 sending 为空。在 Compose 的 .env 设置 MAILGO_MAIL_HOST 为邮件主机名，重新创建 Mailbucket 服务。

固定 Inbucket 3.1.1 镜像如下。

```text
inbucket/inbucket@sha256:4a4c4cf553967e1863e4f48c828774786ac9ee73c53b3a3ecef10f66e5a2cdfb
```

整套或单独部署 Inbucket 均须 `INBUCKET_MAILBOXNAMING=full`、文件存储、全新卷挂到 /storage、25:2500，原生 HTTP 仅容器内或 127.0.0.1:9000。完整模式卷为 data/inbucket-full，保留期配置为 24 小时。另设磁盘监控，容量上限和主动清理也会导致邮件消失。SMTP catch-all 仍可能收到未登记的地址，加号扩展不能作为独立邮箱。

已有上游时执行 `sudo bash deploy/install.sh mailbucket --inbucket-url http://inbucket.internal:9000`，该地址必须从容器内可达，后续 Compose 操作也需设置 INBUCKET_URL。外接模式的历史扫描另需只读挂载相应新卷的 mail 目录。用 sam@example.com 和 sam@example.net 代表两个自有测试域，完成双域实收、读原文、删 A 后 B 完整的验收再切流。不要向示例域外发。

## HTTPS 与域名

反代仅转到 127.0.0.1:8090，不转发原生 Inbucket API、页面或 WebSocket。示例放在自己的 TLS 虚拟主机中，拒绝非本站 Host。代理覆盖来源头。MAILGO_TRUSTED_PROXIES 默认为空，仅填实际直连反代的 CIDR，容器内注意网桥来源。

```nginx
listen 443 ssl;
listen [::]:443 ssl;
server_name mail.example.com;
location / {
    proxy_pass http://127.0.0.1:8090;
    proxy_set_header Host $host;
    proxy_set_header X-Forwarded-For $remote_addr;
    proxy_set_header X-Real-IP $remote_addr;
    proxy_read_timeout 50s;
}
```

配置根域与所需通配子域的 MX 指向 MAILGO_MAIL_HOST。HTTPS 登录后在域名中心生成 TXT，按返回值发布到 `_mailbucket.<域名>`，24 小时内点击验证并重新检测 MX。保持 TXT 可查询。每 6 小时复验，临时解析故障最多沿用上次证明 24 小时加一分钟时钟容差。换挑战会使旧授权失效。单列子域单独验证。

## 权限与限额

- 网页通过同源 JSON POST /auth 登录，使用 8 小时 Secure、HttpOnly、SameSite=Strict Cookie。GET /auth 恢复防伪标记，写操作及 next 需 X-CSRF-Token。POST /logout 作废会话。旧浏览器密码自动清除。
- 脚本用 X-API-Key 或 Authorization Bearer。主凭证管理全局，子 Key 仅在授权域收件，空范围覆盖全部可用域。同域使用者可访问同域邮箱。创建和重置时只显示一次，服务器保留完整 SHA-256 摘要。
- POST /v1/accounts 的 address 为完整地址，或传 localPart、domain、subdomain。返回 tmp_ 令牌，默认 read 一小时，最长 86400 秒且不超过父 Key。按需追加 seen、watch、delete_message、delete_account。POST /v1/token 换发且不延寿，POST /v1/token/revoke 自撤或由管理员传 jti。旧短签名失效。
- 每分钟 MAILGO_RATE_LOGIN=5、MAILGO_RATE_CREATE=20、MAILGO_RATE_READ=120、MAILGO_RATE_SEND=5。登录按来源，其余同时按来源和主体。429 限流看 Retry-After。MAILGO_ADDRESS_QUOTA=2000，子 Key 可设 addressQuota。quota_exceeded 时注销不用的地址。清空邮件、过期或删除历史不会释放名额。
- MAILGO_SEND_ENABLED 默认 false。确需发送时配置域名 sending、TXT、MX、DKIM 和网络出口策略。HTTP 仅管理员。内部 SMTP 提交还需显式模式和证书，不对公网开放。没有新增直投能力。
- Webhook 使用完整邮箱，首次扫描投递尚存消息。接收方按 deliveryId 去重，核对 X-YYDS-Delivery 和签名。更改 URL 默认停用，核对后再启用。参见迁移说明。

## 验证

Go 1.26、Node 和 Docker Compose 可用时运行 `go test ./...`、`go test -race ./...`、`go vet ./...`、`go build ./cmd/mail-go`。隔离主机预载上述摘要后用 `MAILBUCKET_TEST_INBUCKET=1 go test -count=1 ./internal/app -run '^TestM22$'` 启动仅回环、无复用卷的 SMTP 验收容器。
