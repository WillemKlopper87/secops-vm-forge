// Command forge-api serves the Forge portal and REST API.
//
// Environment:
//
//	FORGE_LISTEN              listen address (default 127.0.0.1:8080)
//	FORGE_CALLBACK_KEY        hex HMAC key shared with forge-worker
//	FORGE_ARTIFACT_DIR        where host uploads are stored (default ./var/artifacts)
//	FORGE_DATABASE_URL        Postgres (recommended); without it: in-memory store + YAML images
//	TEMPORAL_ADDRESS          Temporal frontend (default localhost:7233)
//	FORGE_QUOTA_VMS/_VCPU     per-user limits (default 3 / 16)
//
// Authentication, one of:
//
//	FORGE_DEV_MODE=1          header/default-user auth, loopback only (FORGE_DEV_USER)
//	FORGE_AUTH=local          Forge's own accounts (needs FORGE_DATABASE_URL): FORGE_SESSION_KEY,
//	                          FORGE_EMAIL_DOMAINS (who may register), FORGE_SESSION_TTL (8h),
//	                          FORGE_IDLE_TIMEOUT (30m). Create the first administrator with
//	                          `forge-api create-admin -email you@corp.io -name "Your Name"`
//	                          (password on stdin).
//	FORGE_AUTH=oidc (default) FORGE_OIDC_ISSUER, FORGE_OIDC_CLIENT_ID, FORGE_OIDC_CLIENT_SECRET, FORGE_PUBLIC_URL,
//	FORGE_SESSION_KEY (hex, >= 32 bytes), optional FORGE_OIDC_CLI_CLIENT_ID,
//	FORGE_OIDC_EMAIL_DOMAINS (comma list of domains allowed to sign in, e.g. corp.io),
//	FORGE_OIDC_GROUPS_CLAIM (groups), FORGE_OIDC_EMAIL_CLAIM (email), FORGE_GROUP_PREFIX (forge-),
//	FORGE_SESSION_TTL (1h; group changes in the IdP apply within it)
//
// Optional: VAULT_ADDR, VAULT_TOKEN, VAULT_SSH_MOUNT, VAULT_SSH_ROLE enable SSH certificate renewal.
package main

import (
	"context"
	"encoding/hex"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"

	"go.temporal.io/sdk/client"

	"github.com/WillemKlopper87/secops-vm-forge/internal/api"
	"github.com/WillemKlopper87/secops-vm-forge/internal/artifacts"
	"github.com/WillemKlopper87/secops-vm-forge/internal/config"
	"github.com/WillemKlopper87/secops-vm-forge/internal/imagereg"
	"github.com/WillemKlopper87/secops-vm-forge/internal/integrations/vaultssh"
	"github.com/WillemKlopper87/secops-vm-forge/internal/policy"
	"github.com/WillemKlopper87/secops-vm-forge/internal/store"
)

func main() {
	log := slog.New(slog.NewJSONHandler(os.Stdout, nil))
	if len(os.Args) > 1 && os.Args[1] == "create-admin" {
		if err := createAdmin(os.Args[2:], os.Stdin, os.Stdout); err != nil {
			log.Error("create-admin failed", "err", err)
			os.Exit(1)
		}
		return
	}
	if err := run(log); err != nil {
		log.Error("forge-api exited", "err", err)
		os.Exit(1)
	}
}

func run(log *slog.Logger) error {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	listen := config.Env("FORGE_LISTEN", "127.0.0.1:8080")
	cat, err := config.Catalog()
	if err != nil {
		return err
	}
	key, err := config.CallbackKey()
	if err != nil {
		return err
	}
	pol, err := policy.New(ctx)
	if err != nil {
		return err
	}

	var st store.Store
	var images imagereg.Registry
	if url := os.Getenv("FORGE_DATABASE_URL"); url != "" {
		pg, err := store.OpenPostgres(ctx, url)
		if err != nil {
			return err
		}
		defer pg.Close()
		if err := pg.Migrate(ctx); err != nil {
			return err
		}
		st, images = pg, pg
		log.Info("using Postgres store and image registry")
	} else {
		log.Warn("FORGE_DATABASE_URL not set: in-memory store (lost on restart) and YAML image registry")
		st = store.NewMemory()
		if images, err = config.Images(); err != nil {
			return err
		}
	}
	auth, err := authenticator(ctx, log, listen, st)
	if err != nil {
		return err
	}

	topts, mTLS, err := config.TemporalOptions()
	if err != nil {
		return err
	}
	if !mTLS {
		log.Warn("Temporal connection without mutual TLS: anything that can reach it can signal workflows; set TEMPORAL_TLS_CA/CERT/KEY")
	}
	tc, err := client.Dial(topts)
	if err != nil {
		return err
	}
	defer tc.Close()

	quota := policy.Quota{MaxVMs: envInt("FORGE_QUOTA_VMS", 3), MaxVCPU: envInt("FORGE_QUOTA_VCPU", 16)}
	srv := &api.Server{
		Catalog:     cat,
		Images:      images,
		Policy:      pol,
		Store:       st,
		Workflows:   api.TemporalWorkflows{C: tc},
		Artifacts:   artifacts.Dir{Root: config.Env("FORGE_ARTIFACT_DIR", "var/artifacts")},
		Auth:        auth,
		CallbackKey: key,
		Quota:       func(string) policy.Quota { return quota },
		SSH:         sshSigner(log),
		Log:         log,
	}
	hs := &http.Server{
		Addr:              listen,
		Handler:           srv.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       2 * time.Minute,
		WriteTimeout:      2 * time.Minute, // SSE streams extend their own deadline
	}
	go func() {
		<-ctx.Done()
		sctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_ = hs.Shutdown(sctx)
	}()
	log.Info("forge-api listening", "addr", listen, "catalog", cat.Version)
	if err := hs.ListenAndServe(); !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}

func authenticator(ctx context.Context, log *slog.Logger, listen string, st store.Store) (api.Authenticator, error) {
	if os.Getenv("FORGE_DEV_MODE") == "1" {
		host, _, err := net.SplitHostPort(listen)
		if err != nil {
			return nil, err
		}
		if ip := net.ParseIP(host); host != "localhost" && (ip == nil || !ip.IsLoopback()) {
			return nil, errors.New("FORGE_DEV_MODE requires a loopback FORGE_LISTEN address")
		}
		log.Warn("DEV MODE: header-based auth, no CSRF protection; never use in production")
		return api.DevAuth{DefaultUser: os.Getenv("FORGE_DEV_USER")}, nil
	}
	sk, err := hex.DecodeString(os.Getenv("FORGE_SESSION_KEY"))
	if err != nil || len(sk) < 32 {
		return nil, errors.New("FORGE_SESSION_KEY must be >= 32 bytes of hex (openssl rand -hex 32), or set FORGE_DEV_MODE=1")
	}
	mode := config.Env("FORGE_AUTH", "oidc")
	defTTL := time.Hour // OIDC: group changes in the IdP apply within it
	if mode == "local" {
		defTTL = 8 * time.Hour // a working day; idle timeout ends unattended sessions sooner
	}
	ttl, err := envDuration("FORGE_SESSION_TTL", defTTL, 5*time.Minute, 12*time.Hour)
	if err != nil {
		return nil, err
	}
	switch mode {
	case "local":
		if _, isPG := st.(*store.Postgres); !isPG {
			return nil, errors.New("FORGE_AUTH=local needs FORGE_DATABASE_URL: accounts must survive restarts")
		}
		idle, err := envDuration("FORGE_IDLE_TIMEOUT", 30*time.Minute, 5*time.Minute, 4*time.Hour)
		if err != nil {
			return nil, err
		}
		if os.Getenv("FORGE_EMAIL_DOMAINS") == "" {
			return nil, errors.New("FORGE_EMAIL_DOMAINS is required for local accounts (comma list, e.g. corp.io)")
		}
		log.Info("local accounts", "sessionTTL", ttl, "idleTimeout", idle)
		return api.NewLocal(api.LocalConfig{Store: st, SessionKey: sk, SessionTTL: ttl, IdleTimeout: idle,
			EmailDomains: strings.Split(os.Getenv("FORGE_EMAIL_DOMAINS"), ",")})
	case "oidc":
	default:
		return nil, errors.New("FORGE_AUTH must be local or oidc")
	}
	for _, k := range []string{"FORGE_OIDC_ISSUER", "FORGE_OIDC_CLIENT_ID", "FORGE_OIDC_CLIENT_SECRET", "FORGE_PUBLIC_URL", "FORGE_OIDC_EMAIL_DOMAINS"} {
		if os.Getenv(k) == "" {
			return nil, errors.New(k + " is required for OIDC (or set FORGE_DEV_MODE=1)")
		}
	}
	return api.NewOIDC(ctx, api.OIDCConfig{
		Issuer:          os.Getenv("FORGE_OIDC_ISSUER"),
		WebClientID:     os.Getenv("FORGE_OIDC_CLIENT_ID"),
		WebClientSecret: os.Getenv("FORGE_OIDC_CLIENT_SECRET"),
		CLIClientID:     os.Getenv("FORGE_OIDC_CLI_CLIENT_ID"),
		PublicURL:       os.Getenv("FORGE_PUBLIC_URL"),
		SessionKey:      sk,
		SessionTTL:      ttl,
		EmailDomains:    strings.Split(os.Getenv("FORGE_OIDC_EMAIL_DOMAINS"), ","),
		GroupsClaim:     config.Env("FORGE_OIDC_GROUPS_CLAIM", "groups"),
		EmailClaim:      config.Env("FORGE_OIDC_EMAIL_CLAIM", "email"),
		Groups:          api.GroupMapping{Prefix: config.Env("FORGE_GROUP_PREFIX", "forge-")},
	})
}

func envDuration(k string, def, lo, hi time.Duration) (time.Duration, error) {
	v := os.Getenv(k)
	if v == "" {
		return def, nil
	}
	d, err := time.ParseDuration(v)
	if err != nil || d < lo || d > hi {
		return 0, errors.New(k + " must be a duration between " + lo.String() + " and " + hi.String())
	}
	return d, nil
}

func envInt(k string, def int) int {
	if v, err := strconv.Atoi(os.Getenv(k)); err == nil && v > 0 {
		return v
	}
	return def
}

func sshSigner(log *slog.Logger) api.SSHSigner {
	addr := os.Getenv("VAULT_ADDR")
	if addr == "" {
		log.Warn("VAULT_ADDR not set: SSH certificate renewal disabled")
		return nil
	}
	return &vaultssh.Signer{
		Addr:  addr,
		Token: os.Getenv("VAULT_TOKEN"),
		Mount: config.Env("VAULT_SSH_MOUNT", "ssh-client-signer"),
		Role:  config.Env("VAULT_SSH_ROLE", "forge-user"),
	}
}
