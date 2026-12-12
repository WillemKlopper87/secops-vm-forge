// Package gitops records every resolved request in a Git repository
// (requests/<id>.yaml), giving an auditable, replayable history.
package gitops

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"

	"sigs.k8s.io/yaml"

	"github.com/WillemKlopper87/secops-vm-forge/internal/manifest"
)

// LocalGit commits into a local clone with the git CLI and optionally pushes.
// Swap for a GitHub/GitLab API client if approvals should be pull requests.
type LocalGit struct {
	RepoDir string
	Push    bool
	mu      sync.Mutex
}

func (g *LocalGit) git(ctx context.Context, args ...string) (string, error) {
	cmd := exec.CommandContext(ctx, "git", args...) // #nosec G204 -- fixed binary; arguments are passed without a shell
	cmd.Dir = g.RepoDir
	var out, errb bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errb
	if err := cmd.Run(); err != nil {
		return "", fmt.Errorf("git %s: %w: %s", args[0], err, errb.String())
	}
	return strings.TrimSpace(out.String()), nil
}

func (g *LocalGit) CommitRequest(ctx context.Context, r manifest.Resolved) (string, error) {
	g.mu.Lock()
	defer g.mu.Unlock()

	body, err := yaml.Marshal(r)
	if err != nil {
		return "", err
	}
	rel := filepath.ToSlash(filepath.Join("requests", r.Metadata.RequestID+".yaml"))
	abs := filepath.Join(g.RepoDir, rel)
	if err := os.MkdirAll(filepath.Dir(abs), 0o755); err != nil { // #nosec G301 -- non-secret output directory, world-readable by design
		return "", err
	}
	if err := os.WriteFile(abs, body, 0o644); err != nil { // #nosec G306 -- non-secret output file, world-readable by design
		return "", err
	}
	if _, err := g.git(ctx, "add", "--", rel); err != nil {
		return "", err
	}
	// Idempotent under retries: if nothing changed, return current HEAD.
	if _, err := g.git(ctx, "diff", "--cached", "--quiet"); err == nil {
		return g.git(ctx, "rev-parse", "HEAD")
	}
	msg := fmt.Sprintf("request: %s %s (%s, %s)\n\nowner: %s\ntier: %s",
		r.Metadata.RequestID, r.Spec.Hostname, r.Spec.Role, r.Spec.Distro, r.Metadata.Owner, r.Metadata.ApprovalTier)
	if _, err := g.git(ctx, "commit", "-m", msg, "--", rel); err != nil {
		return "", err
	}
	if g.Push {
		if _, err := g.git(ctx, "push"); err != nil {
			return "", err
		}
	}
	return g.git(ctx, "rev-parse", "HEAD")
}
