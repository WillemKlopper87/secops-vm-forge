// Package dryrun provides in-process fakes for every backend so the full
// workflow can run locally against `temporal server start-dev` with no cloud,
// CrowdStrike or SIEM access. Never enable in production.
package dryrun

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"log/slog"
	"strings"
	"sync"
	"time"

	"github.com/WillemKlopper87/secops-vm-forge/internal/activities"
	"github.com/WillemKlopper87/secops-vm-forge/internal/gates/falcon"
	"github.com/WillemKlopper87/secops-vm-forge/internal/gates/siem"
	"github.com/WillemKlopper87/secops-vm-forge/internal/manifest"
)

// Host simulates the VM side: it records the tags the VM would apply and,
// after a delay, uploads a passing ARF and fires the callback.
type Host struct {
	Log         *slog.Logger
	Delay       time.Duration
	PutArtifact func(ctx context.Context, requestID, name string, data []byte) error
	Callback    func(ctx context.Context, requestID string, cb activities.HostCallback) error

	mu      sync.Mutex
	devices map[string]falcon.Device
}

func randHex(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

// ---- Provisioner ----

func (h *Host) Apply(ctx context.Context, r manifest.Resolved, userData []byte) (activities.VMInfo, error) {
	vm := activities.VMInfo{
		InstanceID: "i-dry" + randHex(6),
		PrivateIP:  "10.42.0." + fmt.Sprint(10+len(r.Spec.Hostname)%200),
		FQDN:       r.Spec.Hostname + ".internal.corp",
	}
	h.Log.Info("dryrun: apply", "request", r.Metadata.RequestID, "image", r.Resolution.ImageRef, "userDataBytes", len(userData))

	h.mu.Lock()
	if h.devices == nil {
		h.devices = map[string]falcon.Device{}
	}
	h.devices[r.Spec.Hostname] = falcon.Device{
		AID:      randHex(16),
		Hostname: r.Spec.Hostname,
		Tags:     prefixed(r.Telemetry.Falcon.GroupingTags),
		LastSeen: time.Now(),
	}
	h.mu.Unlock()

	go func() { // #nosec G118 -- detached dry-run simulation outlives the request by design
		time.Sleep(h.Delay)
		bg := context.Background()
		if err := h.PutArtifact(bg, r.Metadata.RequestID, "arf.xml", SampleARF(r.Resolution.AllowedFailRules)); err != nil {
			h.Log.Error("dryrun: put arf", "err", err)
			return
		}
		if err := h.Callback(bg, r.Metadata.RequestID, activities.HostCallback{AnsibleRC: 0, BaselineSHA256: randHex(32)}); err != nil {
			h.Log.Error("dryrun: callback", "err", err)
		}
	}()
	return vm, nil
}

func prefixed(tags []string) []string {
	out := make([]string, len(tags))
	for i, t := range tags {
		out[i] = "SensorGroupingTags/" + t
	}
	return out
}

func (h *Host) op(name string, r manifest.Resolved) error {
	h.Log.Info("dryrun: "+name, "request", r.Metadata.RequestID, "host", r.Spec.Hostname)
	return nil
}
func (h *Host) Isolate(_ context.Context, r manifest.Resolved, _ activities.VMInfo) error {
	return h.op("isolate", r)
}
func (h *Host) Release(_ context.Context, r manifest.Resolved, _ activities.VMInfo) error {
	return h.op("release", r)
}
func (h *Host) Stop(_ context.Context, r manifest.Resolved, _ activities.VMInfo) error {
	return h.op("stop", r)
}
func (h *Host) Start(_ context.Context, r manifest.Resolved, _ activities.VMInfo) error {
	return h.op("start", r)
}
func (h *Host) Destroy(_ context.Context, r manifest.Resolved, _ activities.VMInfo) error {
	h.mu.Lock()
	delete(h.devices, r.Spec.Hostname)
	h.mu.Unlock()
	return h.op("destroy", r)
}

// ---- Falcon ----

func (h *Host) FindByHostname(_ context.Context, hostname string, _ time.Time) ([]falcon.Device, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if d, ok := h.devices[hostname]; ok {
		return []falcon.Device{d}, nil
	}
	return nil, nil
}

func (h *Host) Hide(_ context.Context, aid string) error {
	h.Log.Info("dryrun: falcon hide", "aid", aid)
	return nil
}

// ---- SIEM ----

func (h *Host) FindNonce(_ context.Context, hostname, requestID, nonce string) (siem.Hit, error) {
	h.mu.Lock()
	_, ok := h.devices[hostname]
	h.mu.Unlock()
	if !ok {
		return siem.Hit{}, siem.ErrNotFound
	}
	return siem.Hit{IndexedAt: time.Now(), Host: hostname, Raw: siem.NonceLine(requestID, nonce)}, nil
}

// ---- GitOps / Access / Notify ----

type Git struct{ Log *slog.Logger }

func (g Git) CommitRequest(_ context.Context, r manifest.Resolved) (string, error) {
	g.Log.Info("dryrun: commit manifest", "request", r.Metadata.RequestID)
	return "dry" + randHex(18), nil
}

type Access struct{}

func (Access) Issue(_ context.Context, r manifest.Resolved, vm activities.VMInfo) (activities.AccessInfo, error) {
	return activities.AccessInfo{
		Method:    "ssh-cert",
		Principal: r.Metadata.Owner,
		ExpiresAt: time.Now().Add(8 * time.Hour),
		Detail:    "forgectl ssh " + r.Spec.Hostname + " (via bastion to " + vm.PrivateIP + ")",
	}, nil
}

type Notifier struct{ Log *slog.Logger }

func (n Notifier) Notify(_ context.Context, to, subject, body string) error {
	n.Log.Info("dryrun: notify", "to", to, "subject", subject, "body", body)
	return nil
}

// SampleARF returns a minimal XCCDF result set that passes, with the role's
// excepted rules failing (as they would on a real host).
func SampleARF(allowedFail []string) []byte {
	var b bytes.Buffer
	b.WriteString(`<?xml version="1.0"?><arf:asset-report-collection xmlns:arf="http://scap.nist.gov/schema/asset-reporting-format/1.1"><TestResult xmlns="http://checklists.nist.gov/xccdf/1.2">`)
	for i := range 200 {
		fmt.Fprintf(&b, `<rule-result idref="xccdf_org.ssgproject.content_rule_sample_%02d"><result>pass</result></rule-result>`, i)
	}
	for _, id := range allowedFail {
		fmt.Fprintf(&b, `<rule-result idref=%q><result>fail</result></rule-result>`, id)
	}
	b.WriteString(`<rule-result idref="xccdf_org.ssgproject.content_rule_na"><result>notapplicable</result></rule-result>`)
	b.WriteString(`</TestResult></arf:asset-report-collection>`)
	return []byte(strings.TrimSpace(b.String()))
}

// LastEvent reports simulated hosts as recently seen by the SIEM.
func (h *Host) LastEvent(_ context.Context, hostname string, _ time.Time) (time.Time, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if _, ok := h.devices[hostname]; !ok {
		return time.Time{}, siem.ErrNotFound
	}
	return time.Now(), nil
}
