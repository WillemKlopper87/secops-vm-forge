package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/WillemKlopper87/secops-vm-forge/internal/api"
	"github.com/WillemKlopper87/secops-vm-forge/internal/store"
)

// createAdmin bootstraps the first local administrator:
//
//	forge-api create-admin -email you@corp.io -name "Your Name" < password-file
//
// The password comes from stdin (one line) so it stays out of the process
// list and shell history. The account must set up two-step sign-in at its
// first sign-in.
func createAdmin(args []string, stdin io.Reader, stdout io.Writer) error {
	fs := flag.NewFlagSet("create-admin", flag.ContinueOnError)
	email := fs.String("email", "", "administrator's work email")
	name := fs.String("name", "", "administrator's full name")
	if err := fs.Parse(args); err != nil {
		return err
	}
	e := api.NormalizeEmail(*email)
	if e == "" || !strings.Contains(e, "@") || strings.TrimSpace(*name) == "" {
		return errors.New("usage: forge-api create-admin -email you@corp.io -name \"Your Name\" (password on stdin)")
	}
	line, err := bufio.NewReader(io.LimitReader(stdin, 1024)).ReadString('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		return err
	}
	pw := strings.TrimRight(line, "\r\n")
	if err := api.CheckPassword(pw, e); err != nil {
		return err
	}
	url := os.Getenv("FORGE_DATABASE_URL")
	if url == "" {
		return errors.New("FORGE_DATABASE_URL is required")
	}
	ctx := context.Background()
	pg, err := store.OpenPostgres(ctx, url)
	if err != nil {
		return err
	}
	defer pg.Close()
	if err := pg.Migrate(ctx); err != nil {
		return err
	}
	hash, err := api.HashPassword(pw)
	if err != nil {
		return err
	}
	now := time.Now().UTC()
	u := store.User{Email: e, Name: strings.TrimSpace(*name), Status: store.UserActive, Source: "local",
		Roles: []string{api.RoleAdmin}, PasswordHash: hash, CreatedAt: now, ApprovedAt: now,
		ApprovedBy: "forge-api create-admin", PasswordChangedAt: now}
	if err := pg.CreateUser(ctx, u); err != nil {
		if errors.Is(err, store.ErrUserExists) {
			return fmt.Errorf("%s already exists; manage it on /admin/users", e)
		}
		return err
	}
	detail, _ := json.Marshal(map[string]string{"user": e})
	_ = pg.Audit(ctx, store.AuditEvent{At: now, Actor: "forge-api create-admin", Action: "user-create-admin",
		Detail: detail})
	fmt.Fprintf(stdout, "Created administrator %s. Sign in at /auth/login and set up two-step sign-in.\n", e)
	return nil
}
