// Command forge-agent is the only custom code on a provisioned host. It is
// baked into every golden image and invoked by cloud-init:
//
//	forge-agent pull      --url U --commit C --dest D [--pubkey /etc/forge/bundle.pub]
//	forge-agent siem-meta --request /etc/forge/request.json
//	forge-agent baseline  --out FILE [--hash-dirs /usr/local/bin,/opt]
//	forge-agent callback  --url U --token-file F --arf A --baseline B --ansible-rc R
//	forge-agent scan      [--request /etc/forge/request.json] (weekly timer)
package main

import (
	"fmt"
	"os"
)

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "usage: forge-agent pull|siem-meta|baseline|callback|scan [flags]")
		os.Exit(2)
	}
	var err error
	switch os.Args[1] {
	case "pull":
		err = cmdPull(os.Args[2:])
	case "siem-meta":
		err = cmdSIEMMeta(os.Args[2:])
	case "baseline":
		err = cmdBaseline(os.Args[2:])
	case "callback":
		err = cmdCallback(os.Args[2:])
	case "scan":
		err = cmdScan(os.Args[2:])
	default:
		err = fmt.Errorf("unknown command %q", os.Args[1])
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "forge-agent:", err)
		os.Exit(1)
	}
}
