// Command forge-scaffold drafts a new catalog module from a "missing tool"
// request (exported from the portal) using a local Ollama model, and can open
// the pull request for DevOps + Security review.
//
//	forge-scaffold new -spec request.yaml [-ollama http://127.0.0.1:11434] [-model qwen2.5-coder:14b] [-pr]
//	forge-scaffold render -dir infra/ansible/provision/roles/catalog_<id>
//
// The model only fills a JSON plan; policy checks it and Go renders the role.
// Nothing is executed on any host. Checksums are left as REPLACE for humans.
package main

import (
	"bytes"
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strings"

	"sigs.k8s.io/yaml"

	"github.com/WillemKlopper87/secops-vm-forge/internal/scaffold"
)

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "usage: forge-scaffold new|render [flags]")
		os.Exit(2)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	var err error
	switch os.Args[1] {
	case "new":
		err = cmdNew(ctx, os.Args[2:])
	case "render":
		err = cmdRender(os.Args[2:])
	default:
		err = fmt.Errorf("unknown command %q", os.Args[1])
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "forge-scaffold:", err)
		os.Exit(1)
	}
}

func policy(hosts string) scaffold.Policy {
	if hosts == "" {
		return scaffold.Policy{TrustedHosts: scaffold.DefaultTrustedHosts}
	}
	return scaffold.Policy{TrustedHosts: strings.Split(hosts, ",")}
}

func cmdNew(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("new", flag.ExitOnError)
	spec := fs.String("spec", "", "request spec YAML (from the portal: Catalog requests > Download spec)")
	repo := fs.String("repo", ".", "repository root")
	ollama := fs.String("ollama", envOr("OLLAMA_HOST", "http://127.0.0.1:11434"), "Ollama URL")
	model := fs.String("model", "qwen2.5-coder:14b", "Ollama model")
	trusted := fs.String("trusted-hosts", os.Getenv("FORGE_SCAFFOLD_TRUSTED_HOSTS"), "comma-separated trusted download hosts")
	pr := fs.Bool("pr", false, "create branch, commit, push and open a pull request (needs git and gh)")
	fs.Parse(args) // #nosec G104 -- FlagSet uses ExitOnError

	b, err := os.ReadFile(*spec)
	if err != nil {
		return err
	}
	var r scaffold.Request
	if err := yaml.UnmarshalStrict(b, &r); err != nil {
		return fmt.Errorf("spec: %w", err)
	}
	if *pr {
		if err := cleanTree(*repo); err != nil {
			return err
		}
	}
	fmt.Printf("asking %s (%s) for a plan for %s %s...\n", *ollama, *model, r.ID, r.Version)
	res, err := scaffold.Scaffold(ctx, r, scaffold.Options{
		RepoDir: *repo, Planner: &scaffold.Ollama{URL: *ollama, Model: *model}, Policy: policy(*trusted),
	})
	if err != nil {
		return err
	}
	fmt.Printf("plan accepted after %d attempt(s): %s\n", res.Attempts, res.Plan.Summary)
	for _, w := range res.Findings.Warnings {
		fmt.Println("  warning:", w)
	}
	for _, f := range res.Written {
		fmt.Println("  wrote", f)
	}
	if !*pr {
		fmt.Println("review the files, fill the REPLACE checksums, then commit (or re-run with -pr)")
		return nil
	}
	return openPR(*repo, res)
}

func cmdRender(args []string) error {
	fs := flag.NewFlagSet("render", flag.ExitOnError)
	dir := fs.String("dir", "", "role directory containing forge-plan.json")
	trusted := fs.String("trusted-hosts", os.Getenv("FORGE_SCAFFOLD_TRUSTED_HOSTS"), "comma-separated trusted download hosts")
	fs.Parse(args) // #nosec G104 -- FlagSet uses ExitOnError
	r, p, err := scaffold.LoadPlanFile(filepath.Join(*dir, "forge-plan.json"))
	if err != nil {
		return err
	}
	if f := policy(*trusted).Check(r, p); !f.OK() {
		return errors.New("plan fails policy:\n- " + strings.Join(f.Errors, "\n- "))
	}
	repo, err := filepath.Abs(filepath.Join(*dir, "..", "..", "..", "..", ".."))
	if err != nil {
		return err
	}
	written, err := scaffold.Write(repo, r, p, false)
	for _, f := range written {
		fmt.Println("wrote", f)
	}
	return err
}

func git(repo string, args ...string) (string, error) {
	cmd := exec.Command("git", args...) // #nosec G204 -- fixed binary; arguments are passed without a shell
	cmd.Dir = repo
	var out, errb bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errb
	if err := cmd.Run(); err != nil {
		return "", fmt.Errorf("git %s: %v: %s", args[0], err, errb.String())
	}
	return strings.TrimSpace(out.String()), nil
}

func cleanTree(repo string) error {
	st, err := git(repo, "status", "--porcelain")
	if err != nil {
		return err
	}
	if st != "" {
		return errors.New("working tree has uncommitted changes; commit or stash them before -pr")
	}
	return nil
}

func openPR(repo string, res scaffold.Result) error {
	branch := "catalog/" + res.Request.ID
	if _, err := git(repo, "switch", "-c", branch); err != nil {
		return err
	}
	if _, err := git(repo, append([]string{"add", "--"}, res.Written...)...); err != nil {
		return err
	}
	msg := fmt.Sprintf("catalog: add %s %s (scaffolded, needs review)", res.Request.ID, res.Request.Version)
	if _, err := git(repo, "commit", "-m", msg); err != nil {
		return err
	}
	if _, err := git(repo, "push", "-u", "origin", branch); err != nil {
		return err
	}
	cmd := exec.Command("gh", "pr", "create", "--draft", "--title", msg, "--body", scaffold.PRBody(res)) // #nosec G204 -- fixed binary; arguments are passed without a shell
	cmd.Dir, cmd.Stdout, cmd.Stderr = repo, os.Stdout, os.Stderr
	return cmd.Run()
}

func envOr(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}
