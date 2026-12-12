// Package azurevm stops (deallocates) and starts Azure VMs through Azure
// Resource Manager, implementing provision.PowerController. azurerm can't
// express power state, so OpenTofu handles everything else.
//
// Credentials are the ARM_* service principal the azurerm provider uses.
// Least privilege: a custom role with Microsoft.Compute/virtualMachines/
// deallocate/action and start/action on the VM resource group.
package azurevm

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

	"github.com/WillemKlopper87/secops-vm-forge/internal/integrations/httpx"
)

const apiVersion = "2024-07-01"

var vmID = regexp.MustCompile(`(?i)^/subscriptions/[0-9a-f-]{36}/resourceGroups/[\w.()-]{1,90}/providers/Microsoft\.Compute/virtualMachines/[\w.-]{1,64}$`)

type Client struct {
	TenantID, ClientID, ClientSecret string
	ARM                              string // default https://management.azure.com
	Login                            string // default https://login.microsoftonline.com
	HTTP                             *http.Client
	PollEvery                        time.Duration

	mu     sync.Mutex
	token  string
	expiry time.Time
}

func (c *Client) arm() string {
	if c.ARM != "" {
		return strings.TrimRight(c.ARM, "/")
	}
	return "https://management.azure.com"
}

func (c *Client) accessToken(ctx context.Context) (string, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.token != "" && time.Until(c.expiry) > 2*time.Minute {
		return c.token, nil
	}
	login := c.Login
	if login == "" {
		login = "https://login.microsoftonline.com"
	}
	form := url.Values{
		"grant_type": {"client_credentials"}, "client_id": {c.ClientID}, "client_secret": {c.ClientSecret},
		"scope": {c.arm() + "/.default"},
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost,
		fmt.Sprintf("%s/%s/oauth2/v2.0/token", strings.TrimRight(login, "/"), url.PathEscape(c.TenantID)), strings.NewReader(form.Encode()))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	var tok struct {
		AccessToken string `json:"access_token"`
		ExpiresIn   int    `json:"expires_in"`
	}
	if err := httpx.Do(c.HTTP, req, &tok); err != nil {
		return "", fmt.Errorf("azure login: %w", err)
	}
	c.token, c.expiry = tok.AccessToken, time.Now().Add(time.Duration(tok.ExpiresIn)*time.Second)
	return c.token, nil
}

// action POSTs deallocate/start and waits for the long-running operation.
func (c *Client) action(ctx context.Context, id, action string) error {
	if !vmID.MatchString(id) {
		return fmt.Errorf("azurevm: %q is not a VM resource ID", id)
	}
	tok, err := c.accessToken(ctx)
	if err != nil {
		return err
	}
	req, _ := http.NewRequestWithContext(ctx, http.MethodPost, fmt.Sprintf("%s%s/%s?api-version=%s", c.arm(), id, action, apiVersion), nil)
	req.Header.Set("Authorization", "Bearer "+tok)
	hc := c.HTTP
	if hc == nil {
		hc = httpx.DefaultClient
	}
	resp, err := hc.Do(req)
	if err != nil {
		return err
	}
	resp.Body.Close() // #nosec G104 -- best-effort close of read-only handle
	switch resp.StatusCode {
	case http.StatusOK:
		return nil
	case http.StatusAccepted:
	default:
		return fmt.Errorf("azurevm %s: HTTP %d", action, resp.StatusCode)
	}
	op := resp.Header.Get("Azure-AsyncOperation")
	if op == "" {
		return nil // accepted, no operation to track
	}
	if u, err := url.Parse(op); err != nil || !strings.HasPrefix(op, c.arm()+"/") || u.Host == "" {
		return errors.New("azurevm: unexpected async operation URL")
	}
	every := c.PollEvery
	if every == 0 {
		every = 10 * time.Second
	}
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(every):
		}
		preq, _ := http.NewRequestWithContext(ctx, http.MethodGet, op, nil)
		preq.Header.Set("Authorization", "Bearer "+tok)
		var st struct {
			Status string `json:"status"`
			Error  struct {
				Message string `json:"message"`
			} `json:"error"`
		}
		if err := httpx.Do(c.HTTP, preq, &st); err != nil {
			return err
		}
		switch st.Status {
		case "Succeeded":
			return nil
		case "Failed", "Canceled":
			return fmt.Errorf("azurevm %s %s: %s", action, strings.ToLower(st.Status), st.Error.Message)
		}
	}
}

// Stop deallocates (stops billing for compute), not just powers off.
func (c *Client) Stop(ctx context.Context, id string) error  { return c.action(ctx, id, "deallocate") }
func (c *Client) Start(ctx context.Context, id string) error { return c.action(ctx, id, "start") }
