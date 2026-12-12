// Command forgectl submits and tracks HardenedVMRequests from the terminal.
//
//	forgectl validate -f request.yaml        offline check against the catalog
//	forgectl preview  -f request.yaml        server-side resolve + policy decision
//	forgectl apply    -f request.yaml [-wait]
//	forgectl status   <request-id>
//	forgectl approve  <request-id> [-reject] [-reason "..."]
//	forgectl extend   <request-id> -days 90
//	forgectl ssh      <request-id> [-key ~/.ssh/id_ed25519.pub]   get an 8h SSH certificate
//
//	forgectl login [-issuer URL -client-id ID]   OIDC device flow; or FORGE_OIDC_ISSUER / FORGE_OIDC_CLI_CLIENT_ID
//	forgectl whoami | logout
//
// Environment: FORGE_URL (default http://127.0.0.1:8080); FORGE_TOKEN, a
// personal API token from the portal's Account page (servers with local
// accounts), used instead of `forgectl login`.
// Dev mode only: FORGE_DEV_USER, FORGE_DEV_ROLES are sent as headers.
package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"sigs.k8s.io/yaml"

	"github.com/WillemKlopper87/secops-vm-forge/internal/config"
	"github.com/WillemKlopper87/secops-vm-forge/internal/manifest"
	"github.com/WillemKlopper87/secops-vm-forge/internal/workflow"
)

func main() {
	if len(os.Args) < 2 {
		usage()
	}
	var err error
	cmd, args := os.Args[1], os.Args[2:]
	switch cmd {
	case "validate":
		err = cmdValidate(args)
	case "preview":
		err = cmdPreview(args)
	case "apply":
		err = cmdApply(args)
	case "status":
		err = cmdStatus(args)
	case "approve":
		err = cmdApprove(args)
	case "extend":
		err = cmdExtend(args)
	case "ssh":
		err = cmdSSH(args)
	case "login":
		err = cmdLogin(args)
	case "logout":
		err = cmdLogout(args)
	case "whoami":
		err = cmdWhoami(args)
	default:
		usage()
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, "usage: forgectl login|logout|whoami|validate|preview|apply|status|approve|extend|ssh ...")
	os.Exit(2)
}

// readSpec accepts either a bare Spec or a full Request document.
func readSpec(path string) (manifest.Spec, error) {
	b, err := os.ReadFile(path) // #nosec G304 -- path comes from operator-supplied flags/config, not remote input
	if err != nil {
		return manifest.Spec{}, err
	}
	var wrapper struct {
		Spec *manifest.Spec `json:"spec"`
	}
	if err := yaml.Unmarshal(b, &wrapper); err == nil && wrapper.Spec != nil {
		return *wrapper.Spec, nil
	}
	var s manifest.Spec
	if err := yaml.UnmarshalStrict(b, &s); err != nil {
		return s, fmt.Errorf("%s: %w", path, err)
	}
	return s, nil
}

func fileFlag(fs *flag.FlagSet) *string { return fs.String("f", "", "request file (YAML or JSON)") }

func cmdValidate(args []string) error {
	fs := flag.NewFlagSet("validate", flag.ExitOnError)
	f := fileFlag(fs)
	fs.Parse(args) // #nosec G104 -- FlagSet uses ExitOnError
	spec, err := readSpec(*f)
	if err != nil {
		return err
	}
	cat, err := config.Catalog()
	if err != nil {
		return err
	}
	if err := manifest.Validate(spec, cat); err != nil {
		if v, ok := manifest.AsValidation(err); ok {
			for _, e := range v {
				fmt.Printf("  ✗ %s\n", e)
			}
			return fmt.Errorf("%d problem(s)", len(v))
		}
		return err
	}
	fmt.Printf("✓ valid against catalog %s\n", cat.Version)
	return nil
}

func cmdPreview(args []string) error {
	fs := flag.NewFlagSet("preview", flag.ExitOnError)
	f := fileFlag(fs)
	fs.Parse(args) // #nosec G104 -- FlagSet uses ExitOnError
	spec, err := readSpec(*f)
	if err != nil {
		return err
	}
	var resp struct {
		Decision struct {
			Tier string   `json:"tier"`
			Deny []string `json:"deny"`
		} `json:"decision"`
		YAML   string                    `json:"yaml"`
		Errors manifest.ValidationErrors `json:"errors"`
	}
	code, err := call("POST", "/api/v1/requests/preview", spec, &resp)
	if err != nil {
		return err
	}
	for _, e := range resp.Errors {
		fmt.Printf("  ✗ %s\n", e)
	}
	for _, d := range resp.Decision.Deny {
		fmt.Printf("  ✗ policy: %s\n", d)
	}
	if code != http.StatusOK {
		return fmt.Errorf("request would be rejected (HTTP %d)", code)
	}
	fmt.Printf("# approval tier: %s\n%s", resp.Decision.Tier, resp.YAML)
	return nil
}

func cmdApply(args []string) error {
	fs := flag.NewFlagSet("apply", flag.ExitOnError)
	f := fileFlag(fs)
	wait := fs.Bool("wait", false, "follow progress until a terminal state")
	fs.Parse(args) // #nosec G104 -- FlagSet uses ExitOnError
	spec, err := readSpec(*f)
	if err != nil {
		return err
	}
	var resp struct {
		RequestID    string                    `json:"requestId"`
		ApprovalTier string                    `json:"approvalTier"`
		Errors       manifest.ValidationErrors `json:"errors"`
		Decision     struct{ Deny []string }   `json:"decision"`
		Error        string                    `json:"error"`
	}
	code, err := call("POST", "/api/v1/requests", spec, &resp)
	if err != nil {
		return err
	}
	if code != http.StatusCreated {
		for _, e := range resp.Errors {
			fmt.Printf("  ✗ %s\n", e)
		}
		for _, d := range resp.Decision.Deny {
			fmt.Printf("  ✗ policy: %s\n", d)
		}
		return fmt.Errorf("rejected (HTTP %d) %s", code, resp.Error)
	}
	fmt.Printf("submitted %s (%s)\n", resp.RequestID, resp.ApprovalTier)
	if !*wait {
		return nil
	}
	return follow(resp.RequestID)
}

func follow(id string) error {
	shown := 0
	for {
		st, err := getStatus(id)
		if err != nil {
			return err
		}
		for _, e := range st.Events[shown:] {
			fmt.Printf("%s  %-20s %s\n", e.At.Format("15:04:05"), e.Stage, e.Msg)
		}
		shown = len(st.Events)
		switch st.State {
		case workflow.StateReady:
			return nil
		case workflow.StateRejected, workflow.StateFailed, workflow.StateDestroyed, workflow.StateQuarantined:
			return fmt.Errorf("request ended in state %s", st.State)
		}
		time.Sleep(3 * time.Second)
	}
}

func getStatus(id string) (workflow.Status, error) {
	var st workflow.Status
	code, err := call("GET", "/api/v1/requests/"+id, nil, &st)
	if err == nil && code != http.StatusOK {
		err = fmt.Errorf("status: HTTP %d", code)
	}
	return st, err
}

func cmdStatus(args []string) error {
	if len(args) != 1 {
		return errors.New("usage: forgectl status <request-id>")
	}
	st, err := getStatus(args[0])
	if err != nil {
		return err
	}
	out, _ := yaml.Marshal(st)
	fmt.Print(string(out))
	return nil
}

func cmdApprove(args []string) error {
	fs := flag.NewFlagSet("approve", flag.ExitOnError)
	reject := fs.Bool("reject", false, "reject instead of approve")
	reason := fs.String("reason", "", "reason (recorded in the audit trail)")
	if len(args) < 1 {
		return errors.New("usage: forgectl approve <request-id> [-reject] [-reason ...]")
	}
	fs.Parse(args[1:]) // #nosec G104 -- FlagSet uses ExitOnError
	code, err := call("POST", "/api/v1/requests/"+args[0]+"/approval",
		map[string]any{"approved": !*reject, "reason": *reason}, nil)
	if err == nil && code != http.StatusAccepted {
		err = fmt.Errorf("HTTP %d", code)
	}
	return err
}

func cmdExtend(args []string) error {
	fs := flag.NewFlagSet("extend", flag.ExitOnError)
	days := fs.Int("days", 90, "days to extend")
	if len(args) < 1 {
		return errors.New("usage: forgectl extend <request-id> -days N")
	}
	fs.Parse(args[1:]) // #nosec G104 -- FlagSet uses ExitOnError
	code, err := call("POST", "/api/v1/requests/"+args[0]+"/lease", map[string]int{"days": *days}, nil)
	if err == nil && code != http.StatusAccepted {
		err = fmt.Errorf("HTTP %d", code)
	}
	return err
}

var httpClient = &http.Client{Timeout: 30 * time.Second}

func call(method, path string, body, out any) (int, error) {
	var rd io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return 0, err
		}
		rd = bytes.NewReader(b)
	}
	base := strings.TrimRight(config.Env("FORGE_URL", "http://127.0.0.1:8080"), "/")
	req, err := http.NewRequest(method, base+path, rd) // #nosec G704 -- URL is operator-configured (FORGE_URL/issuer/integration endpoint), not end-user input
	if err != nil {
		return 0, err
	}
	req.Header.Set("Content-Type", "application/json")
	if u := os.Getenv("FORGE_DEV_USER"); u != "" { // dev-mode servers only
		req.Header.Set("X-Forge-Dev-User", u)
		req.Header.Set("X-Forge-Dev-Roles", os.Getenv("FORGE_DEV_ROLES"))
		req.Header.Set("X-Forge-Dev-Teams", os.Getenv("FORGE_DEV_TEAMS"))
	} else if pat := os.Getenv("FORGE_TOKEN"); pat != "" { // personal API token (local accounts)
		if req.URL.Scheme != "https" && !loopbackURL(req.URL) {
			return 0, errors.New("FORGE_TOKEN is only sent over https (or to a loopback address)")
		}
		req.Header.Set("Authorization", "Bearer "+pat)
	} else {
		tok, err := bearerToken(req.Context())
		if err != nil {
			return 0, err
		}
		if tok != "" {
			req.Header.Set("Authorization", "Bearer "+tok)
		}
	}
	resp, err := httpClient.Do(req) // #nosec G704 -- URL is operator-configured (FORGE_URL/issuer/integration endpoint), not end-user input
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	if out != nil && strings.HasPrefix(resp.Header.Get("Content-Type"), "application/json") {
		if err := json.NewDecoder(resp.Body).Decode(out); err != nil && !errors.Is(err, io.EOF) {
			return resp.StatusCode, err
		}
	}
	return resp.StatusCode, nil
}

func loopbackURL(u *url.URL) bool {
	h := u.Hostname()
	if h == "localhost" {
		return true
	}
	ip := net.ParseIP(h)
	return ip != nil && ip.IsLoopback()
}
