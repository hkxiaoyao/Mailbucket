package main

import (
	"context"
	"crypto/tls"
	"errors"
	"flag"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/hkxiaoyao/Mailbucket/internal/app"
)

type options struct {
	mode                string
	httpAddr            string
	smtpAddr            string
	envFile             string
	keysFile            string
	domainsFile         string
	healthFile          string
	usageFile           string
	statsFile           string
	webhooksFile        string
	deliveriesFile      string
	openAPIFile         string
	sendLogFile         string
	dkimKeyFile         string
	dkimSelector        string
	uiFile              string
	mailDataBase        string
	historyArchiveDir   string
	mailboxHistoryFile  string
	historyEventsFile   string
	historySettingsFile string
	historyStateFile    string
	inbucketURL         string
	mailHost            string
	certFile            string
	certKeyFile         string
}

func main() {
	opt := parseFlags()
	switch opt.mode {
	case "preflight", "backup", "migrate", "restore":
		if err := app.Offline(opt.mode, envOr("MAILGO_DATA_DIR", "./data"), envOr("MAILGO_BACKUP_DIR", "./backup")); err != nil {
			log.Fatal(err)
		}
		log.Print("检查完成，请核对 TXT 和监听登记，旧投递记录不能还原监听。")
		return
	case "smtp", "all":
		if os.Getenv("MAILGO_SEND_ENABLED") != "true" {
			log.Fatal("MAILGO_SEND_ENABLED=true required")
		}
	case "http":
	default:
		log.Fatal("unknown mode")
	}
	cfg := app.Config{
		ListenAddr:            opt.httpAddr,
		EnvFile:               opt.envFile,
		KeysFile:              opt.keysFile,
		DomainsFile:           opt.domainsFile,
		HealthFile:            opt.healthFile,
		UsageFile:             opt.usageFile,
		StatsFile:             opt.statsFile,
		WebhooksFile:          opt.webhooksFile,
		WebhookDeliveriesFile: opt.deliveriesFile,
		OpenAPIFile:           opt.openAPIFile,
		SendLogFile:           opt.sendLogFile,
		MailboxHistoryFile:    opt.mailboxHistoryFile,
		HistoryEventsFile:     opt.historyEventsFile,
		HistorySettingsFile:   opt.historySettingsFile,
		HistoryStateFile:      opt.historyStateFile,
		HistoryArchiveDir:     opt.historyArchiveDir,
		DKIMKeyFile:           opt.dkimKeyFile,
		DKIMSelector:          opt.dkimSelector,
		UIFile:                opt.uiFile,
		MailDataBase:          opt.mailDataBase,
		InbucketURL:           opt.inbucketURL,
		MailHost:              opt.mailHost,
		RequireMigratedKeys:   true, DisableJobs: opt.mode == "smtp",
	}
	application, err := app.New(cfg)
	if err != nil {
		log.Fatalf("初始化失败: %v", err)
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	var httpServer *http.Server
	var smtpServer *app.SMTPServer
	var smtpListener net.Listener
	errorsCh := make(chan error, 3)
	servers := 0

	if opt.mode == "all" || opt.mode == "http" {
		httpServer = &http.Server{
			Addr:              opt.httpAddr,
			Handler:           application.Handler(),
			ReadHeaderTimeout: 10 * time.Second,
			ReadTimeout:       35 * time.Second,
			WriteTimeout:      40 * time.Second,
			IdleTimeout:       90 * time.Second,
			MaxHeaderBytes:    1 << 20,
		}
		servers++
		go func() {
			log.Printf("HTTP 监听 %s", opt.httpAddr)
			err := httpServer.ListenAndServe()
			if errors.Is(err, http.ErrServerClosed) {
				err = nil
			}
			errorsCh <- err
		}()
	}

	if opt.mode == "all" || opt.mode == "smtp" {
		smtpServer, err = application.NewSMTPServer(app.SMTPConfig{
			Addr: opt.smtpAddr, Domain: opt.mailHost, CertFile: opt.certFile, KeyFile: opt.certKeyFile,
		})
		if err != nil {
			log.Fatalf("SMTP 初始化失败: %v", err)
		}
		smtpListener, err = tls.Listen("tcp", opt.smtpAddr, smtpServer.TLSConfig())
		if err != nil {
			log.Fatalf("SMTP 监听失败: %v", err)
		}
		servers++
		go func() {
			log.Printf("SMTP implicit TLS 监听 %s", opt.smtpAddr)
			errorsCh <- smtpServer.Serve(smtpListener)
		}()
	}

	if servers == 0 {
		log.Fatalf("未知模式 %q；可用 all/http/smtp", opt.mode)
	}

	select {
	case <-ctx.Done():
		log.Printf("收到退出信号，开始优雅关闭")
	case serveErr := <-errorsCh:
		if serveErr != nil {
			log.Printf("服务异常退出: %v", serveErr)
		}
	}

	shutdownCtx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	if httpServer != nil {
		_ = httpServer.Shutdown(shutdownCtx)
	}
	if smtpServer != nil {
		_ = smtpServer.Shutdown(shutdownCtx)
	}
	if smtpListener != nil {
		_ = smtpListener.Close()
	}
	if err := application.Close(); err != nil {
		log.Printf("状态刷盘失败: %v", err)
	}
}

func parseFlags() options {
	var opt options
	flag.StringVar(&opt.mode, "mode", envOr("MAILGO_MODE", "http"), "运行模式: http/all/smtp/preflight/backup/migrate/restore")
	flag.StringVar(&opt.httpAddr, "http-addr", envOr("MAILGO_HTTP_ADDR", "127.0.0.1:8090"), "HTTP 监听地址")
	flag.StringVar(&opt.smtpAddr, "smtp-addr", envOr("MAILGO_SMTP_ADDR", "127.0.0.1:465"), "SMTP TLS 监听地址")
	flag.StringVar(&opt.envFile, "env-file", envOr("MAILGO_ENV_FILE", "./data/mailbucket.env"), "主密码 env 文件")
	flag.StringVar(&opt.keysFile, "keys-file", envOr("MAILGO_KEYS_FILE", "./data/keys.json"), "Key 数据")
	flag.StringVar(&opt.domainsFile, "domains-file", envOr("MAILGO_DOMAINS_FILE", "./data/domains.json"), "域名数据")
	flag.StringVar(&opt.healthFile, "health-file", envOr("MAILGO_HEALTH_FILE", "./data/domain_health.json"), "健康缓存")
	flag.StringVar(&opt.usageFile, "usage-file", envOr("MAILGO_USAGE_FILE", "./data/key_usage.json"), "Key 调用统计")
	flag.StringVar(&opt.statsFile, "stats-file", envOr("MAILGO_STATS_FILE", "./data/stats.json"), "统计数据")
	flag.StringVar(&opt.webhooksFile, "webhooks-file", envOr("MAILGO_WEBHOOKS_FILE", "./data/webhooks.json"), "Webhook 配置")
	flag.StringVar(&opt.deliveriesFile, "deliveries-file", envOr("MAILGO_DELIVERIES_FILE", "./data/webhook_deliveries.json"), "Webhook 投递记录")
	flag.StringVar(&opt.openAPIFile, "openapi-file", envOr("MAILGO_OPENAPI_FILE", "./baseline/openapi.yaml"), "OpenAPI 文档")
	flag.StringVar(&opt.sendLogFile, "send-log-file", envOr("MAILGO_SEND_LOG_FILE", "./data/send_log.json"), "发件记录")
	flag.StringVar(&opt.mailboxHistoryFile, "mailbox-history-file", envOr("MAILGO_MAILBOX_HISTORY_FILE", "./data/mailbox_history.json"), "历史邮箱记录")
	flag.StringVar(&opt.historyEventsFile, "history-events-file", envOr("MAILGO_HISTORY_EVENTS_FILE", "./data/history_events.json"), "历史收发事件")
	flag.StringVar(&opt.historySettingsFile, "history-settings-file", envOr("MAILGO_HISTORY_SETTINGS_FILE", "./data/history_settings.json"), "历史设置")
	flag.StringVar(&opt.historyStateFile, "history-state-file", envOr("MAILGO_HISTORY_STATE_FILE", "./data/history_state.json"), "历史扫描状态")
	flag.StringVar(&opt.historyArchiveDir, "history-archive-dir", envOr("MAILGO_HISTORY_ARCHIVE_DIR", "./data/archive"), "历史正文归档目录")
	flag.StringVar(&opt.dkimKeyFile, "dkim-key-file", envOr("MAILGO_DKIM_KEY_FILE", "./data/dkim/private.pem"), "DKIM 私钥")
	flag.StringVar(&opt.dkimSelector, "dkim-selector", envOr("MAILGO_DKIM_SELECTOR", "dkim"), "DKIM selector")
	flag.StringVar(&opt.uiFile, "ui-file", envOr("MAILGO_UI_FILE", "./prod/new_index.html"), "UI HTML 文件")
	flag.StringVar(&opt.mailDataBase, "mail-data", envOr("MAILGO_MAIL_DATA", "./data/inbucket-full/mail"), "Inbucket 邮件数据目录")
	flag.StringVar(&opt.inbucketURL, "inbucket-url", envOr("MAILGO_INBUCKET_URL", "http://127.0.0.1:9000"), "Inbucket API")
	flag.StringVar(&opt.mailHost, "mail-host", envOr("MAILGO_MAIL_HOST", "mail.example.com"), "邮件主机名")
	flag.StringVar(&opt.certFile, "cert-file", envOr("MAILGO_CERT_FILE", "./data/tls/fullchain.pem"), "TLS 证书")
	flag.StringVar(&opt.certKeyFile, "cert-key-file", envOr("MAILGO_CERT_KEY_FILE", "./data/tls/privkey.pem"), "TLS 私钥")
	flag.Parse()
	return opt
}

func envOr(name, fallback string) string {
	if value := os.Getenv(name); value != "" {
		return value
	}
	return fallback
}
