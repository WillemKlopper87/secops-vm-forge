// Package policy evaluates approval tier and deny rules with embedded OPA.
// Rego lives next to the catalog so policy changes are reviewed PRs.
package policy

import (
	"context"
	"embed"
	"encoding/json"
	"fmt"
	"io/fs"

	"github.com/open-policy-agent/opa/v1/rego"

	"github.com/WillemKlopper87/secops-vm-forge/internal/catalog"
	"github.com/WillemKlopper87/secops-vm-forge/internal/manifest"
)

//go:embed rego/*.rego
var defaultRego embed.FS

type Quota struct {
	MaxVMs     int `json:"maxVMs"`
	ActiveVMs  int `json:"activeVMs"`
	MaxVCPU    int `json:"maxVCPU"`
	ActiveVCPU int `json:"activeVCPU"`
}

type Decision struct {
	Tier string   `json:"tier"`
	Deny []string `json:"deny"`
}

func (d Decision) Allowed() bool { return len(d.Deny) == 0 }

type Engine struct {
	q rego.PreparedEvalQuery
}

// New compiles the embedded rego. Use NewFromFS to load an external policy repo.
func New(ctx context.Context) (*Engine, error) {
	sub, err := fs.Sub(defaultRego, "rego")
	if err != nil {
		return nil, err
	}
	return NewFromFS(ctx, sub)
}

func NewFromFS(ctx context.Context, fsys fs.FS) (*Engine, error) {
	opts := []func(*rego.Rego){rego.Query("data.forge.decision.decision")}
	err := fs.WalkDir(fsys, ".", func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		src, err := fs.ReadFile(fsys, path)
		if err != nil {
			return err
		}
		opts = append(opts, rego.Module(path, string(src)))
		return nil
	})
	if err != nil {
		return nil, err
	}
	q, err := rego.New(opts...).PrepareForEval(ctx)
	if err != nil {
		return nil, fmt.Errorf("compile policy: %w", err)
	}
	return &Engine{q: q}, nil
}

func (e *Engine) Decide(ctx context.Context, req manifest.Request, profile catalog.ComputeProfile, quota Quota) (Decision, error) {
	// Round-trip through JSON so rego sees the same field names as the API.
	raw, err := json.Marshal(map[string]any{"request": req, "profile": profile, "quota": quota})
	if err != nil {
		return Decision{}, err
	}
	var input map[string]any
	if err := json.Unmarshal(raw, &input); err != nil {
		return Decision{}, err
	}

	rs, err := e.q.Eval(ctx, rego.EvalInput(input))
	if err != nil {
		return Decision{}, fmt.Errorf("evaluate policy: %w", err)
	}
	if len(rs) != 1 || len(rs[0].Expressions) != 1 {
		return Decision{}, fmt.Errorf("policy returned no decision")
	}
	out, err := json.Marshal(rs[0].Expressions[0].Value)
	if err != nil {
		return Decision{}, err
	}
	var d Decision
	if err := json.Unmarshal(out, &d); err != nil {
		return Decision{}, fmt.Errorf("decode decision: %w", err)
	}
	if d.Tier == "" {
		d.Tier = manifest.TierSecurityReview // fail closed
	}
	return d, nil
}
