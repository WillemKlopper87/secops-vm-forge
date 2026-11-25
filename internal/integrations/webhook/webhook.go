// Package webhook implements activities.Notifier with an incoming-webhook
// POST of {"text": ...} — the format Slack and Mattermost accept (Teams
// workflows can be configured to read the same field).
package webhook

import (
	"context"
	"fmt"
	"net/http"

	"github.com/WillemKlopper87/secops-vm-forge/internal/integrations/httpx"
)

type Notifier struct {
	URL  string
	HTTP *http.Client
}

func (n Notifier) Notify(ctx context.Context, to, subject, body string) error {
	req, err := httpx.JSONRequest(ctx, http.MethodPost, n.URL, map[string]string{
		"text": fmt.Sprintf("*%s*\nfor: %s\n%s", subject, to, body),
	})
	if err != nil {
		return err
	}
	return httpx.Do(n.HTTP, req, nil)
}
