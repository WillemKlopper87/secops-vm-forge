// Package vspherevm stops and starts vSphere VMs through the vCenter
// Automation REST API (vSphere 7.0U2+ /api paths), implementing
// provision.PowerController. Credentials are the VSPHERE_* values the
// OpenTofu vsphere provider reads; give the account a role limited to
// VirtualMachine.Interact.PowerOn/PowerOff on the Forge VM folder.
package vspherevm

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"strings"
	"sync"

	"github.com/WillemKlopper87/secops-vm-forge/internal/integrations/httpx"
)

var moid = regexp.MustCompile(`^vm-[0-9]{1,10}$`)

type Client struct {
	Server, User, Password string // Server: vcenter.internal.corp (no scheme)
	HTTP                   *http.Client

	mu      sync.Mutex
	session string
}

func (c *Client) base() string {
	return "https://" + strings.TrimSuffix(strings.TrimPrefix(c.Server, "https://"), "/")
}

func (c *Client) login(ctx context.Context, force bool) (string, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.session != "" && !force {
		return c.session, nil
	}
	req, _ := http.NewRequestWithContext(ctx, http.MethodPost, c.base()+"/api/session", nil)
	req.SetBasicAuth(c.User, c.Password)
	var id string
	if err := httpx.Do(c.HTTP, req, &id); err != nil {
		return "", fmt.Errorf("vcenter login: %w", err)
	}
	if id == "" {
		return "", errors.New("vcenter login: empty session")
	}
	c.session = id
	return id, nil
}

func (c *Client) power(ctx context.Context, vm, action string) error {
	if !moid.MatchString(vm) {
		return fmt.Errorf("vspherevm: %q is not a VM managed object ID", vm)
	}
	for attempt := range 2 {
		sid, err := c.login(ctx, attempt > 0)
		if err != nil {
			return err
		}
		req, _ := http.NewRequestWithContext(ctx, http.MethodPost, fmt.Sprintf("%s/api/vcenter/vm/%s/power?action=%s", c.base(), vm, action), nil)
		req.Header.Set("vmware-api-session-id", sid)
		err = httpx.Do(c.HTTP, req, nil)
		var se *httpx.StatusError
		switch {
		case err == nil:
			return nil
		case errors.As(err, &se) && se.Code == http.StatusUnauthorized && attempt == 0:
			continue // session expired
		case errors.As(err, &se) && se.Code == http.StatusBadRequest && strings.Contains(se.Body, "ALREADY_IN_DESIRED_STATE"):
			return nil // idempotent
		default:
			return err
		}
	}
	return nil
}

// Stop powers off (hard). The guest has already been told by the lease
// workflow's notification; long-lived VMs have no unsaved state contract.
func (c *Client) Stop(ctx context.Context, vm string) error  { return c.power(ctx, vm, "stop") }
func (c *Client) Start(ctx context.Context, vm string) error { return c.power(ctx, vm, "start") }
