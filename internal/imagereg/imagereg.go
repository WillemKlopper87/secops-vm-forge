// Package imagereg resolves (distro, target) to the newest golden image that
// passed the OpenSCAP gate.
package imagereg

import (
	"context"
	"errors"
	"fmt"
	"os"
	"regexp"
	"slices"
	"strings"
	"time"

	"sigs.k8s.io/yaml"
)

type Image struct {
	Distro     string    `json:"distro"`
	Target     string    `json:"target"`
	Ref        string    `json:"ref"` // AMI ID, Azure gallery image version ID, vSphere template path
	Version    string    `json:"version"`
	BuiltAt    time.Time `json:"builtAt"`
	OSCAPScore float64   `json:"oscapScore"`
	// Provenance (optional for hand-seeded entries).
	OSCAPEvaluated int    `json:"oscapEvaluated,omitempty"`
	SSGVersion     string `json:"ssgVersion,omitempty"`
	BuildRunID     string `json:"buildRunId,omitempty"` // Packer run UUID
	SourceImage    string `json:"sourceImage,omitempty"`
	Deprecated     bool   `json:"deprecated,omitempty"`
	// CVE gate evidence: the SHA-256 of the CycloneDX SBOM kept with the
	// build evidence, and at registration the number of blocking-severity
	// findings accepted by an exception or with no fix shipped yet.
	SBOMSHA256  string `json:"sbomSha256,omitempty"`
	CVEExcepted int    `json:"cveExcepted,omitempty"`
	CVEUnfixed  int    `json:"cveUnfixed,omitempty"`
}

var ErrNoImage = errors.New("no registered image for distro/target")

type Registry interface {
	Latest(ctx context.Context, distro, target string) (Image, error)
}

// Lookup finds registered images by ref, deprecated ones included. Both
// registries implement it; the portal uses it to show each VM's image age.
type Lookup interface {
	ByRefs(ctx context.Context, refs []string) (map[string]Image, error)
}

// Static is a file-backed registry for development. Production: Postgres,
// written by forge-imagereg from the Packer CI pipeline.
type Static struct{ images []Image }

type staticFile struct {
	Images []Image `json:"images"`
}

func ParseStatic(data []byte) (*Static, error) {
	var f staticFile
	if err := yaml.UnmarshalStrict(data, &f); err != nil {
		return nil, fmt.Errorf("parse images: %w", err)
	}
	return &Static{images: f.Images}, nil
}

// Images returns a copy of every entry in the file, deprecated ones included.
func (s *Static) Images() []Image { return append([]Image(nil), s.images...) }

func (s *Static) Latest(_ context.Context, distro, target string) (Image, error) {
	var best *Image
	for i := range s.images {
		img := &s.images[i]
		if img.Distro != distro || img.Target != target || img.Deprecated {
			continue
		}
		if best == nil || img.BuiltAt.After(best.BuiltAt) {
			best = img
		}
	}
	if best == nil {
		return Image{}, fmt.Errorf("%w: %s on %s", ErrNoImage, distro, target)
	}
	return *best, nil
}

func (s *Static) ByRefs(_ context.Context, refs []string) (map[string]Image, error) {
	out := map[string]Image{}
	for _, img := range s.images {
		if slices.Contains(refs, img.Ref) {
			out[img.Ref] = img
		}
	}
	return out, nil
}

// AppendStatic adds img to a registry file (creating it if needed). It
// refuses duplicates by Ref so a re-run of CI can't double-register.
func AppendStatic(path string, img Image) error {
	var f staticFile
	if b, err := os.ReadFile(path); err == nil { // #nosec G304 -- path comes from operator-supplied flags/config, not remote input
		if err := yaml.UnmarshalStrict(b, &f); err != nil {
			return fmt.Errorf("parse %s: %w", path, err)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if slices.ContainsFunc(f.Images, func(i Image) bool { return i.Ref == img.Ref }) {
		return fmt.Errorf("image %s already registered", img.Ref)
	}
	f.Images = append(f.Images, img)
	out, err := yaml.Marshal(f)
	if err != nil {
		return err
	}
	header := "# Image registry. Written by forge-imagereg register; production uses Postgres.\n"
	return os.WriteFile(path, []byte(header+string(out)), 0o644) // #nosec G306 -- non-secret output file, world-readable by design
}

// PackerArtifact is one build from a Packer manifest post-processor file.
type PackerArtifact struct {
	Name       string `json:"name"`
	Builder    string `json:"builder_type"`
	ArtifactID string `json:"artifact_id"` // amazon-ebs: "eu-west-1:ami-0123,..."
	RunUUID    string `json:"packer_run_uuid"`
}

// LastArtifact returns the named build from the most recent Packer run.
func LastArtifact(manifest []byte, buildName string) (PackerArtifact, error) {
	var m struct {
		Builds  []PackerArtifact `json:"builds"`
		LastRun string           `json:"last_run_uuid"`
	}
	if err := yaml.Unmarshal(manifest, &m); err != nil {
		return PackerArtifact{}, fmt.Errorf("parse packer manifest: %w", err)
	}
	for i := len(m.Builds) - 1; i >= 0; i-- {
		b := m.Builds[i]
		if b.RunUUID == m.LastRun && b.Name == buildName {
			return b, nil
		}
	}
	return PackerArtifact{}, fmt.Errorf("no build %q in last packer run %s", buildName, m.LastRun)
}

// AMIForRegion extracts the AMI for region from an amazon-ebs artifact ID.
func (a PackerArtifact) AMIForRegion(region string) (string, error) {
	for _, part := range strings.Split(a.ArtifactID, ",") {
		r, ami, ok := strings.Cut(strings.TrimSpace(part), ":")
		if ok && r == region && strings.HasPrefix(ami, "ami-") {
			return ami, nil
		}
	}
	return "", fmt.Errorf("artifact %q has no AMI for region %s", a.ArtifactID, region)
}

var (
	azureVersionID = regexp.MustCompile(`(?i)^/subscriptions/[0-9a-f-]{36}/resourceGroups/[\w.()-]+/providers/Microsoft\.Compute/galleries/[\w.]+/images/[\w.-]+/versions/(\d+\.\d+\.\d+)$`)
	vsphereRef     = regexp.MustCompile(`^[\w.-]+(/[\w.-]+)*$`)
)

// ResolveRef turns a Packer artifact into the reference the OpenTofu module
// expects. AWS reads the AMI for region from the manifest; Azure and vSphere
// take an explicit ref (their artifact IDs vary by plugin version), validated
// here and required to carry the image version being registered.
func ResolveRef(provider string, art PackerArtifact, region, ref, version string) (string, error) {
	switch provider {
	case "aws":
		if region == "" {
			return "", fmt.Errorf("register: -region is required for aws")
		}
		return art.AMIForRegion(region)
	case "azure":
		m := azureVersionID.FindStringSubmatch(ref)
		if m == nil {
			return "", fmt.Errorf("register: %q is not an Azure Compute Gallery image version ID", ref)
		}
		if m[1] != version {
			return "", fmt.Errorf("register: gallery version %s does not match -version %s", m[1], version)
		}
		return ref, nil
	case "vsphere":
		if !vsphereRef.MatchString(ref) || !strings.HasSuffix(ref, version) {
			return "", fmt.Errorf("register: %q must be folder/template ending in the image version %s", ref, version)
		}
		return ref, nil
	}
	return "", fmt.Errorf("register: unknown provider %q", provider)
}
