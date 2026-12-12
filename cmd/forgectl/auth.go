package main

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/oauth2"
)

// Credentials live in ~/.config/forge/credentials.json (0600): the IdP's
// device-flow client settings plus the current ID and refresh tokens.
type credentials struct {
	Issuer       string    `json:"issuer"`
	ClientID     string    `json:"clientId"`
	TokenURL     string    `json:"tokenUrl"`
	DeviceURL    string    `json:"deviceUrl"`
	IDToken      string    `json:"idToken"`
	RefreshToken string    `json:"refreshToken,omitempty"`
	Expiry       time.Time `json:"expiry"`
}

func credPath() (string, error) {
	dir, err := os.UserConfigDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, "forge", "credentials.json"), nil
}

func loadCreds() (*credentials, error) {
	p, err := credPath()
	if err != nil {
		return nil, err
	}
	b, err := os.ReadFile(p) // #nosec G304 -- path comes from operator-supplied flags/config, not remote input
	if err != nil {
		return nil, err
	}
	var c credentials
	return &c, json.Unmarshal(b, &c)
}

func saveCreds(c *credentials) error {
	p, err := credPath()
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		return err
	}
	b, _ := json.MarshalIndent(c, "", "  ") // #nosec G117 -- field is intentionally sent to the API; never logged
	tmp := p + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, p)
}

func (c *credentials) oauth() *oauth2.Config {
	return &oauth2.Config{
		ClientID: c.ClientID,
		Endpoint: oauth2.Endpoint{TokenURL: c.TokenURL, DeviceAuthURL: c.DeviceURL, AuthStyle: oauth2.AuthStyleInParams},
		Scopes:   []string{"openid", "email", "profile", "offline_access"},
	}
}

// jwtExpiry reads exp from a JWT without verifying it (the server verifies;
// this only decides when to refresh).
func jwtExpiry(tok string) time.Time {
	parts := strings.Split(tok, ".")
	if len(parts) != 3 {
		return time.Time{}
	}
	b, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return time.Time{}
	}
	var claims struct {
		Exp int64 `json:"exp"`
	}
	if json.Unmarshal(b, &claims) != nil {
		return time.Time{}
	}
	return time.Unix(claims.Exp, 0)
}

func (c *credentials) apply(t *oauth2.Token) error {
	id, _ := t.Extra("id_token").(string)
	if id == "" {
		return errors.New("identity provider returned no id_token (is the openid scope allowed for this client?)")
	}
	c.IDToken, c.Expiry = id, jwtExpiry(id)
	if t.RefreshToken != "" {
		c.RefreshToken = t.RefreshToken
	}
	return nil
}

// bearerToken returns a valid ID token, refreshing it if it expires within a minute.
func bearerToken(ctx context.Context) (string, error) {
	c, err := loadCreds()
	if err != nil {
		return "", nil // not logged in: the server answers 401 with a clear message
	}
	if time.Until(c.Expiry) > time.Minute {
		return c.IDToken, nil
	}
	if c.RefreshToken == "" {
		return "", errors.New("session expired: run `forgectl login`")
	}
	t, err := c.oauth().TokenSource(ctx, &oauth2.Token{RefreshToken: c.RefreshToken, Expiry: time.Unix(1, 0)}).Token()
	if err != nil {
		return "", errors.New("session expired: run `forgectl login`")
	}
	if err := c.apply(t); err != nil {
		return "", err
	}
	return c.IDToken, saveCreds(c)
}

func discover(ctx context.Context, issuer string) (tokenURL, deviceURL string, err error) {
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, strings.TrimRight(issuer, "/")+"/.well-known/openid-configuration", nil) // #nosec G704 -- URL is operator-configured (FORGE_URL/issuer/integration endpoint), not end-user input
	resp, err := httpClient.Do(req)                                                                                                    // #nosec G704 -- URL is operator-configured (FORGE_URL/issuer/integration endpoint), not end-user input
	if err != nil {
		return "", "", err
	}
	defer resp.Body.Close()
	var d struct {
		Issuer    string `json:"issuer"`
		Token     string `json:"token_endpoint"`
		DeviceURL string `json:"device_authorization_endpoint"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&d); err != nil {
		return "", "", fmt.Errorf("oidc discovery: %w", err)
	}
	if strings.TrimRight(d.Issuer, "/") != strings.TrimRight(issuer, "/") {
		return "", "", fmt.Errorf("oidc discovery: issuer mismatch (%q)", d.Issuer)
	}
	if d.DeviceURL == "" {
		return "", "", errors.New("identity provider does not support the device authorization grant")
	}
	return d.Token, d.DeviceURL, nil
}

func cmdLogin(args []string) error {
	fs := flag.NewFlagSet("login", flag.ExitOnError)
	issuer := fs.String("issuer", os.Getenv("FORGE_OIDC_ISSUER"), "OIDC issuer URL")
	clientID := fs.String("client-id", os.Getenv("FORGE_OIDC_CLI_CLIENT_ID"), "public client ID for forgectl")
	fs.Parse(args) // #nosec G104 -- FlagSet uses ExitOnError
	if *issuer == "" || *clientID == "" {
		return errors.New("set -issuer and -client-id (or FORGE_OIDC_ISSUER / FORGE_OIDC_CLI_CLIENT_ID)")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	defer cancel()
	tokenURL, deviceURL, err := discover(ctx, *issuer)
	if err != nil {
		return err
	}
	c := &credentials{Issuer: *issuer, ClientID: *clientID, TokenURL: tokenURL, DeviceURL: deviceURL}
	da, err := c.oauth().DeviceAuth(ctx)
	if err != nil {
		return fmt.Errorf("device authorization: %w", err)
	}
	fmt.Printf("To sign in, open %s and enter code %s\n", da.VerificationURI, da.UserCode)
	if da.VerificationURIComplete != "" {
		fmt.Printf("(or open %s)\n", da.VerificationURIComplete)
	}
	t, err := c.oauth().DeviceAccessToken(ctx, da)
	if err != nil {
		return fmt.Errorf("sign-in not completed: %w", err)
	}
	if err := c.apply(t); err != nil {
		return err
	}
	if err := saveCreds(c); err != nil {
		return err
	}
	return cmdWhoami(nil)
}

func cmdLogout([]string) error {
	p, err := credPath()
	if err != nil {
		return err
	}
	if err := os.Remove(p); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	fmt.Println("signed out")
	return nil
}

func cmdWhoami([]string) error {
	var me struct {
		Email       string   `json:"email"`
		Team        string   `json:"team"`
		Roles       []string `json:"roles"`
		ApproverFor []string `json:"approverFor"`
		LinuxUser   string   `json:"linuxUser"`
		Error       string   `json:"error"`
	}
	code, err := call("GET", "/api/v1/me", nil, &me)
	if err != nil {
		return err
	}
	if code != http.StatusOK {
		return fmt.Errorf("HTTP %d: %s", code, me.Error)
	}
	fmt.Printf("%s (team %s, roles %s", me.Email, me.Team, strings.Join(me.Roles, ","))
	if len(me.ApproverFor) > 0 {
		fmt.Printf(", approves %s", strings.Join(me.ApproverFor, ","))
	}
	fmt.Printf(") · VM login: %s\n", me.LinuxUser)
	return nil
}
