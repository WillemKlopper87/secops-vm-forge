// Package falcon verifies that a freshly provisioned host registered with
// CrowdStrike Falcon with a unique AID and the expected grouping tags.
package falcon

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"
)

type Device struct {
	AID      string
	Hostname string
	Tags     []string
	LastSeen time.Time
}

// HostAPI is the slice of the Falcon Hosts API the gate needs. The production
// implementation wraps github.com/crowdstrike/gofalcon:
//
//	hosts.QueryDevicesByFilter (filter "hostname:'<h>'+last_seen:>'<t>'")
//	hosts.GetDeviceDetailsV2   (to read tags and last_seen)
//
// The API client needs only the Hosts:read scope.
type HostAPI interface {
	FindByHostname(ctx context.Context, hostname string, seenSince time.Time) ([]Device, error)
}

// ErrNotReady means "try again later" (sensor not registered yet, tags pending).
var ErrNotReady = errors.New("falcon: not ready")

// ErrDuplicateAID is fatal: two live sensors claim this hostname, which usually
// means a golden image was sealed with an AID still in it.
var ErrDuplicateAID = errors.New("falcon: duplicate AIDs for hostname")

type Gate struct {
	API   HostAPI
	Clock func() time.Time
}

// Verify returns the host's AID once exactly one recently-seen sensor carries
// every expected tag (comparison is case-insensitive; Falcon may normalise case).
func (g *Gate) Verify(ctx context.Context, hostname string, wantTags []string) (string, error) {
	now := time.Now
	if g.Clock != nil {
		now = g.Clock
	}
	devs, err := g.API.FindByHostname(ctx, hostname, now().Add(-15*time.Minute))
	if err != nil {
		return "", fmt.Errorf("falcon lookup: %w", err)
	}
	switch len(devs) {
	case 0:
		return "", fmt.Errorf("%w: no sensor seen for %s", ErrNotReady, hostname)
	case 1:
	default:
		aids := make([]string, len(devs))
		for i, d := range devs {
			aids[i] = d.AID
		}
		return "", fmt.Errorf("%w: %s -> %v", ErrDuplicateAID, hostname, aids)
	}

	d := devs[0]
	have := make([]string, len(d.Tags))
	for i, t := range d.Tags {
		// Falcon reports sensor tags as "SensorGroupingTags/<tag>".
		have[i] = strings.ToLower(strings.TrimPrefix(t, "SensorGroupingTags/"))
	}
	var missing []string
	for _, w := range wantTags {
		if !slices.Contains(have, strings.ToLower(w)) {
			missing = append(missing, w)
		}
	}
	if len(missing) > 0 {
		return "", fmt.Errorf("%w: tags not applied yet: %s", ErrNotReady, strings.Join(missing, ","))
	}
	return d.AID, nil
}
