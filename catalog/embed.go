// Package catalogdata embeds the default catalog files so binaries work
// without a checkout. Production deployments load from the catalog Git repo.
package catalogdata

import _ "embed"

//go:embed catalog.yaml
var Catalog []byte

//go:embed images.yaml
var Images []byte

//go:embed baseline.yaml
var Baseline []byte
