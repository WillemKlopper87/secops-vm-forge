package main

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/WillemKlopper87/secops-vm-forge/internal/rsyslogmeta"
)

// ---- siem-meta ---------------------------------------------------------------

// cmdSIEMMeta writes the rsyslog template that stamps Forge metadata onto
// every forwarded event. The image's /etc/rsyslog.d/90-forge-siem.conf
// includes this file; the image ships a placeholder (request_id
// "unprovisioned") so forwarding works from first boot.
func cmdSIEMMeta(args []string) error {
	fs := flag.NewFlagSet("siem-meta", flag.ExitOnError)
	reqPath := fs.String("request", "/etc/forge/request.json", "resolved request")
	out := fs.String("out", "/etc/forge/rsyslog-meta.conf", "rsyslog template file")
	unit := fs.String("restart-unit", "", "systemd unit to restart after writing (e.g. rsyslog)")
	fs.Parse(args) // #nosec G104 -- FlagSet uses ExitOnError

	b, err := os.ReadFile(*reqPath)
	if err != nil {
		return err
	}
	var r struct {
		Metadata struct{ RequestID, Owner string }               `json:"metadata"`
		Spec     struct{ Hostname, Role, Target, Distro string } `json:"spec"`
	}
	if err := json.Unmarshal(b, &r); err != nil {
		return err
	}
	conf := append([]byte("# Written by forge-agent siem-meta. Do not edit.\n"), rsyslogmeta.Render(map[string]string{
		"forge_request_id": r.Metadata.RequestID,
		"forge_owner":      r.Metadata.Owner,
		"forge_role":       r.Spec.Role,
		"forge_target":     r.Spec.Target,
		"forge_distro":     r.Spec.Distro,
	})...)
	tmp := *out + ".tmp"
	if err := os.WriteFile(tmp, conf, 0o644); err != nil { // #nosec G306 -- non-secret output file, world-readable by design
		return err
	}
	if err := os.Rename(tmp, *out); err != nil {
		return err
	}
	if *unit != "" {
		return exec.Command("systemctl", "restart", *unit).Run() // #nosec G204 -- fixed binary; arguments are passed without a shell
	}
	return nil
}

// ---- baseline ----------------------------------------------------------------

type Package struct {
	Name    string `json:"name"`
	Version string `json:"version"`
}

type FileHash struct {
	Path   string `json:"path"`
	SHA256 string `json:"sha256"`
}

type Baseline struct {
	Hostname    string     `json:"hostname"`
	CollectedAt time.Time  `json:"collectedAt"`
	Packages    []Package  `json:"packages"`
	Executables []FileHash `json:"executables"`
}

const (
	maxHashedFiles = 20000
	maxHashSize    = 512 << 20
)

func cmdBaseline(args []string) error {
	fs := flag.NewFlagSet("baseline", flag.ExitOnError)
	out := fs.String("out", "/var/lib/forge/baseline.json", "output file")
	dirs := fs.String("hash-dirs", "/usr/local/bin,/usr/local/sbin,/opt", "comma-separated dirs to hash executables in")
	fs.Parse(args) // #nosec G104 -- FlagSet uses ExitOnError

	host, _ := os.Hostname()
	b := Baseline{Hostname: host, CollectedAt: time.Now().UTC()}
	pkgs, err := listPackages()
	if err != nil {
		return err
	}
	b.Packages = pkgs
	for _, d := range strings.Split(*dirs, ",") {
		if d = strings.TrimSpace(d); d != "" {
			hashExecutables(d, &b.Executables)
		}
	}
	data, err := json.MarshalIndent(b, "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(*out), 0o750); err != nil {
		return err
	}
	return os.WriteFile(*out, data, 0o640) // #nosec G306 -- non-secret output file, world-readable by design
}

func listPackages() ([]Package, error) {
	var cmd *exec.Cmd
	switch {
	case has("dpkg-query"):
		cmd = exec.Command("dpkg-query", "-W", "-f=${Package}\t${Version}\n")
	case has("rpm"):
		cmd = exec.Command("rpm", "-qa", "--qf", "%{NAME}\t%{VERSION}-%{RELEASE}.%{ARCH}\n")
	default:
		return nil, errors.New("baseline: neither dpkg-query nor rpm found")
	}
	out, err := cmd.Output()
	if err != nil {
		return nil, err
	}
	var pkgs []Package
	sc := bufio.NewScanner(bytes.NewReader(out))
	for sc.Scan() {
		if name, ver, ok := strings.Cut(sc.Text(), "\t"); ok {
			pkgs = append(pkgs, Package{Name: name, Version: ver})
		}
	}
	return pkgs, sc.Err()
}

func has(bin string) bool { _, err := exec.LookPath(bin); return err == nil }

func hashExecutables(root string, out *[]FileHash) {
	_ = filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil || len(*out) >= maxHashedFiles {
			return nil
		}
		if !d.Type().IsRegular() {
			return nil
		}
		info, err := d.Info()
		if err != nil || info.Mode()&0o111 == 0 || info.Size() > maxHashSize {
			return nil
		}
		f, err := os.Open(p) // #nosec G122,G304 -- read-only hashing of regular files; no write or privilege boundary crossed; path comes from operator-supplied flags/config, not remote input
		if err != nil {
			return nil
		}
		defer f.Close()
		h := sha256.New()
		if _, err := io.Copy(h, f); err != nil {
			return nil
		}
		*out = append(*out, FileHash{Path: p, SHA256: hex.EncodeToString(h.Sum(nil))})
		return nil
	})
}

// ---- callback ----------------------------------------------------------------

func cmdCallback(args []string) error {
	fs := flag.NewFlagSet("callback", flag.ExitOnError)
	u := fs.String("url", "", "callback URL")
	tokenFile := fs.String("token-file", "/etc/forge/callback-token", "one-time token")
	arfPath := fs.String("arf", "/var/lib/forge/arf.xml", "OpenSCAP ARF results")
	basePath := fs.String("baseline", "/var/lib/forge/baseline.json", "baseline JSON")
	rcPath := fs.String("ansible-rc", "/var/lib/forge/ansible.rc", "file holding ansible exit code")
	reportPath := fs.String("report", "/etc/forge/report.json", "weekly scan report secret and URL")
	fs.Parse(args) // #nosec G104 -- FlagSet uses ExitOnError

	tok, err := os.ReadFile(*tokenFile)
	if err != nil {
		return err
	}
	arf, err := os.ReadFile(*arfPath)
	if err != nil {
		return err
	}
	base, err := os.ReadFile(*basePath)
	if err != nil {
		return err
	}
	rc := -1
	if b, err := os.ReadFile(*rcPath); err == nil {
		if n, err := strconv.Atoi(strings.TrimSpace(string(b))); err == nil {
			rc = n
		}
	}
	sum := sha256.Sum256(base)
	fields := map[string]any{
		"ansibleRc":      rc,
		"arf":            base64.StdEncoding.EncodeToString(arf),
		"baseline":       base64.StdEncoding.EncodeToString(base),
		"baselineSha256": hex.EncodeToString(sum[:]),
	}
	// Register the weekly report secret by its hash. Without it the scan
	// still runs and reaches the SIEM; only the portal view is missing.
	if kh, err := reportKeyHash(*reportPath); err != nil {
		fmt.Fprintln(os.Stderr, "forge-agent: no compliance report key:", err)
	} else {
		fields["reportKeySha256"] = kh
	}
	body, err := json.Marshal(fields)
	if err != nil {
		return err
	}

	c := &http.Client{Timeout: 2 * time.Minute}
	var lastErr error
	for attempt := range 6 {
		if attempt > 0 {
			time.Sleep(time.Duration(attempt*attempt) * 5 * time.Second)
		}
		req, _ := http.NewRequest(http.MethodPost, *u, bytes.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Authorization", "Bearer "+strings.TrimSpace(string(tok)))
		resp, err := c.Do(req)
		if err != nil {
			lastErr = err
			continue
		}
		var accepted struct {
			Report *reportGrant `json:"report"`
		}
		if resp.StatusCode == http.StatusAccepted {
			_ = json.NewDecoder(io.LimitReader(resp.Body, 64<<10)).Decode(&accepted)
		}
		resp.Body.Close() // #nosec G104 -- best-effort close of read-only handle
		switch {
		case resp.StatusCode == http.StatusAccepted:
			_ = os.Remove(*tokenFile) // single use
			fmt.Println("callback accepted")
			if accepted.Report != nil {
				if err := saveReportURL(*u, *accepted.Report, *reportPath); err != nil {
					fmt.Fprintln(os.Stderr, "forge-agent: compliance report URL not saved:", err)
				}
			}
			return nil
		case resp.StatusCode >= 500:
			lastErr = fmt.Errorf("callback: HTTP %d", resp.StatusCode)
		default: // 4xx: retrying will not help
			return fmt.Errorf("callback rejected: HTTP %d", resp.StatusCode)
		}
	}
	return lastErr
}
