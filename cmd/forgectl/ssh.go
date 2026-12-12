package main

import (
	"errors"
	"flag"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// cmdSSH asks forge-api to sign the user's public key and writes the
// certificate next to the key (<key>-cert.pub), where OpenSSH picks it up.
func cmdSSH(args []string) error {
	fs := flag.NewFlagSet("ssh", flag.ExitOnError)
	home, _ := os.UserHomeDir()
	keyPath := fs.String("key", filepath.Join(home, ".ssh", "id_ed25519.pub"), "public key to certify")
	if len(args) < 1 || strings.HasPrefix(args[0], "-") {
		return errors.New("usage: forgectl ssh <request-id> [-key path.pub]")
	}
	id := args[0]
	fs.Parse(args[1:]) // #nosec G104 -- FlagSet uses ExitOnError
	if !strings.HasSuffix(*keyPath, ".pub") {
		return errors.New("-key must be the .pub file; the private key never leaves your machine")
	}
	pub, err := os.ReadFile(*keyPath)
	if err != nil {
		return err
	}
	var resp struct {
		Certificate string    `json:"certificate"`
		Principal   string    `json:"principal"`
		ValidBefore time.Time `json:"validBefore"`
		Host        string    `json:"host"`
		HowTo       string    `json:"howTo"`
		Error       string    `json:"error"`
	}
	code, err := call("POST", "/api/v1/requests/"+id+"/ssh-cert", map[string]string{"publicKey": strings.TrimSpace(string(pub))}, &resp)
	if err != nil {
		return err
	}
	if code != http.StatusOK {
		return fmt.Errorf("HTTP %d: %s", code, resp.Error)
	}
	certPath := strings.TrimSuffix(*keyPath, ".pub") + "-cert.pub"
	if err := os.WriteFile(certPath, []byte(resp.Certificate+"\n"), 0o644); err != nil { // #nosec G306 -- non-secret output file, world-readable by design
		return err
	}
	fmt.Printf("certificate for %s written to %s (valid until %s)\n", resp.Principal, certPath, resp.ValidBefore.Local().Format(time.RFC1123))
	if resp.HowTo != "" {
		fmt.Println("connect:", resp.HowTo)
	} else if resp.Host != "" {
		fmt.Printf("connect: ssh %s@%s\n", resp.Principal, resp.Host)
	}
	return nil
}
