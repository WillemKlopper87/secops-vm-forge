// Package falconapi talks to the CrowdStrike Falcon REST API directly (OAuth2
// client credentials) and implements falcon.HostAPI and activities.FalconAdmin.
//
// API client scopes: Hosts: Read (gate) and Hosts: Write (hide on decommission).
// Base URLs: https://api.crowdstrike.com (US-1), https://api.us-2.crowdstrike.com,
// https://api.eu-1.crowdstrike.com, https://api.laggar.gcw.crowdstrike.com (GovCloud).
package falconapi

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/WillemKlopper87/secops-vm-forge/internal/gates/falcon"
	"github.com/WillemKlopper87/secops-vm-forge/internal/integrations/httpx"
)

type Client struct {
	BaseURL      string
	ClientID     string
	ClientSecret string
	HTTP         *http.Client

	mu     sync.Mutex
	token  string
	expiry time.Time
}

// FQL values are interpolated into a filter string; only allow what a
// validated hostname or AID can contain.
var (
	safeHostname = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,62}$`)
	safeAID      = regexp.MustCompile(`^[0-9a-f]{32}$`)
)

func (c *Client) accessToken(ctx context.Context, force bool) (string, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !force && c.token != "" && time.Until(c.expiry) > time.Minute {
		return c.token, nil
	}
	form := url.Values{"client_id": {c.ClientID}, "client_secret": {c.ClientSecret}}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimRight(c.BaseURL, "/")+"/oauth2/token",
		strings.NewReader(form.Encode()))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	var tok struct {
		AccessToken string `json:"access_token"`
		ExpiresIn   int    `json:"expires_in"`
	}
	if err := httpx.Do(c.HTTP, req, &tok); err != nil {
		return "", fmt.Errorf("falcon oauth2: %w", err)
	}
	if tok.AccessToken == "" {
		return "", errors.New("falcon oauth2: empty access token")
	}
	c.token, c.expiry = tok.AccessToken, time.Now().Add(time.Duration(tok.ExpiresIn)*time.Second)
	return c.token, nil
}

// call performs an authenticated request, refreshing the token once on 401.
func (c *Client) call(ctx context.Context, method, path string, q url.Values, body, out any) error {
	u := strings.TrimRight(c.BaseURL, "/") + path
	if len(q) > 0 {
		u += "?" + q.Encode()
	}
	for attempt := 0; attempt < 2; attempt++ {
		tok, err := c.accessToken(ctx, attempt > 0)
		if err != nil {
			return err
		}
		req, err := httpx.JSONRequest(ctx, method, u, body)
		if err != nil {
			return err
		}
		req.Header.Set("Authorization", "Bearer "+tok)
		err = httpx.Do(c.HTTP, req, out)
		var se *httpx.StatusError
		if errors.As(err, &se) && se.Code == http.StatusUnauthorized && attempt == 0 {
			continue
		}
		return err
	}
	return nil
}

type resources[T any] struct {
	Resources []T `json:"resources"`
	Errors    []struct {
		Code    int    `json:"code"`
		Message string `json:"message"`
	} `json:"errors"`
}

// FindByHostname implements falcon.HostAPI.
func (c *Client) FindByHostname(ctx context.Context, hostname string, seenSince time.Time) ([]falcon.Device, error) {
	if !safeHostname.MatchString(hostname) {
		return nil, fmt.Errorf("falcon: refusing unsafe hostname %q", hostname)
	}
	filter := fmt.Sprintf("hostname:'%s'+last_seen:>='%s'", hostname, seenSince.UTC().Format(time.RFC3339))
	var ids resources[string]
	if err := c.call(ctx, http.MethodGet, "/devices/queries/devices/v1",
		url.Values{"filter": {filter}, "limit": {"100"}}, nil, &ids); err != nil {
		return nil, err
	}
	if len(ids.Resources) == 0 {
		return nil, nil
	}
	var details resources[struct {
		DeviceID string   `json:"device_id"`
		Hostname string   `json:"hostname"`
		Tags     []string `json:"tags"`
		LastSeen string   `json:"last_seen"`
	}]
	if err := c.call(ctx, http.MethodGet, "/devices/entities/devices/v2",
		url.Values{"ids": ids.Resources}, nil, &details); err != nil {
		return nil, err
	}
	out := make([]falcon.Device, 0, len(details.Resources))
	for _, d := range details.Resources {
		seen, _ := time.Parse(time.RFC3339, d.LastSeen)
		out = append(out, falcon.Device{AID: d.DeviceID, Hostname: d.Hostname, Tags: d.Tags, LastSeen: seen})
	}
	return out, nil
}

// Hide implements activities.FalconAdmin (decommission: stop counting the
// host as offline; it remains searchable in Falcon).
func (c *Client) Hide(ctx context.Context, aid string) error {
	if !safeAID.MatchString(aid) {
		return fmt.Errorf("falcon: refusing unexpected AID %q", aid)
	}
	return c.call(ctx, http.MethodPost, "/devices/entities/devices-actions/v2",
		url.Values{"action_name": {"hide_host"}}, map[string]any{"ids": []string{aid}}, nil)
}
