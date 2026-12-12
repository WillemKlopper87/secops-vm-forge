package gitops

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/WillemKlopper87/secops-vm-forge/internal/manifest"
)

func run(t *testing.T, dir string, args ...string) string {
	t.Helper()
	cmd := exec.Command("git", args...)
	cmd.Dir = dir
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %v: %v\n%s", args, err, out)
	}
	return strings.TrimSpace(string(out))
}

func newRepo(t *testing.T) string {
	t.Helper()
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not installed")
	}
	dir := t.TempDir()
	run(t, dir, "init", "-q")
	run(t, dir, "config", "user.email", "t@example.com")
	run(t, dir, "config", "user.name", "t")
	run(t, dir, "config", "commit.gpgsign", "false")
	return dir
}

func resolved(id string) manifest.Resolved {
	r := manifest.Resolved{}
	r.Metadata = manifest.Metadata{RequestID: id, Owner: "alice", ApprovalTier: "auto", CreatedAt: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)}
	r.Spec.Hostname, r.Spec.Role, r.Spec.Distro = "dev-box-01", "developer", "ubuntu-24.04"
	return r
}

func TestCommitRequest(t *testing.T) {
	dir := newRepo(t)
	g := &LocalGit{RepoDir: dir}
	ctx := context.Background()

	sha, err := g.CommitRequest(ctx, resolved("req-1"))
	if err != nil {
		t.Fatal(err)
	}
	if sha != run(t, dir, "rev-parse", "HEAD") {
		t.Errorf("returned sha %s is not HEAD", sha)
	}
	if _, err := os.Stat(filepath.Join(dir, "requests", "req-1.yaml")); err != nil {
		t.Fatal(err)
	}
	msg := run(t, dir, "log", "-1", "--format=%B")
	for _, want := range []string{"request: req-1 dev-box-01 (developer, ubuntu-24.04)", "owner: alice", "tier: auto"} {
		if !strings.Contains(msg, want) {
			t.Errorf("commit message lacks %q:\n%s", want, msg)
		}
	}

	// Retry with identical content is a no-op returning the same HEAD.
	sha2, err := g.CommitRequest(ctx, resolved("req-1"))
	if err != nil || sha2 != sha {
		t.Fatalf("idempotent retry: sha=%s err=%v", sha2, err)
	}
	if n := run(t, dir, "rev-list", "--count", "HEAD"); n != "1" {
		t.Errorf("commits = %s, want 1", n)
	}

	// Changed content produces a new commit.
	changed := resolved("req-1")
	changed.Metadata.Owner = "bob"
	sha3, err := g.CommitRequest(ctx, changed)
	if err != nil || sha3 == sha {
		t.Fatalf("changed content: sha=%s err=%v", sha3, err)
	}
}

func TestCommitRequestPush(t *testing.T) {
	remote := t.TempDir()
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not installed")
	}
	run(t, remote, "init", "-q", "--bare")
	dir := newRepo(t)
	run(t, dir, "remote", "add", "origin", remote)
	run(t, dir, "config", "push.autoSetupRemote", "true")

	sha, err := (&LocalGit{RepoDir: dir, Push: true}).CommitRequest(context.Background(), resolved("req-2"))
	if err != nil {
		t.Fatal(err)
	}
	if got := run(t, remote, "rev-parse", "HEAD"); got != sha {
		t.Errorf("remote HEAD = %s, want %s", got, sha)
	}
}

func TestCommitRequestErrors(t *testing.T) {
	// Not a git repository: add fails and the error names the git subcommand.
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not installed")
	}
	_, err := (&LocalGit{RepoDir: t.TempDir()}).CommitRequest(context.Background(), resolved("req-3"))
	if err == nil || !strings.Contains(err.Error(), "git add") {
		t.Fatalf("err = %v", err)
	}
}
