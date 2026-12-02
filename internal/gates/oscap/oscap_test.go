package oscap

import (
	"encoding/xml"
	"strings"
	"testing"
	"time"
)

func TestRequireEvaluatedCatchesContentMismatch(t *testing.T) {
	// A datastream that doesn't recognise the OS: almost everything notapplicable.
	arf := `<r><rule-result idref="a"><result>pass</result></rule-result>` +
		strings.Repeat(`<rule-result idref="x"><result>notapplicable</result></rule-result>`, 300) + `</r>`
	s, err := Evaluate(strings.NewReader(arf), nil)
	if err != nil {
		t.Fatal(err)
	}
	if !s.Pass || s.Percent != 100 {
		t.Fatalf("precondition: naive score should look perfect, got %+v", s)
	}
	s.RequireEvaluated(150)
	if s.Pass || !strings.Contains(s.Reason, "datastream may not match") {
		t.Fatalf("mismatch not caught: %+v", s)
	}
}

func TestTailoringAndIndex(t *testing.T) {
	out, err := Tailoring(TailoringSpec{
		ID: "xccdf_forge_tailoring_t", Benchmark: "/ds.xml", ProfileID: "xccdf_forge_profile_server",
		Extends: "xccdf_org.ssgproject.content_profile_cis_level1_server", Title: `A & "B"`,
		Deselect: []string{"r2", "r1"}, SetValues: map[string]string{"v_b": "ufw", "v_a": "x<y"}, GeneratedAt: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC),
	})
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Profile struct {
			ID      string `xml:"id,attr"`
			Extends string `xml:"extends,attr"`
			Title   string `xml:"title"`
			Select  []struct {
				IDRef    string `xml:"idref,attr"`
				Selected string `xml:"selected,attr"`
			} `xml:"select"`
			SetValue []struct {
				IDRef string `xml:"idref,attr"`
				Value string `xml:",chardata"`
			} `xml:"set-value"`
		} `xml:"Profile"`
	}
	if err := xml.Unmarshal(out, &doc); err != nil {
		t.Fatalf("tailoring is not valid XML: %v\n%s", err, out)
	}
	p := doc.Profile
	if p.ID != "xccdf_forge_profile_server" || p.Title != `A & "B"` || len(p.Select) != 2 ||
		p.Select[0].IDRef != "r1" || p.Select[0].Selected != "false" {
		t.Fatalf("unexpected tailoring: %+v", p)
	}
	if len(p.SetValue) != 2 || p.SetValue[0].IDRef != "v_a" || p.SetValue[0].Value != "x<y" || p.SetValue[1].Value != "ufw" {
		t.Fatalf("set-values not rendered sorted and escaped: %+v", p.SetValue)
	}

	ds := `<ds:data-stream-collection xmlns:ds="x"><Benchmark>` +
		`<Profile id="P1"><select idref="R1" selected="true"/><select idref="R2" selected="false"/></Profile>` +
		`<Profile id="P2"/><Value id="V1"/><Group><select idref="R2" selected="true"/><Rule id="R1"/><Rule id="R2"/></Group></Benchmark></ds:data-stream-collection>`
	idx, err := IndexDatastream(strings.NewReader(ds))
	if err != nil {
		t.Fatal(err)
	}
	if !idx.Rules["R1"] || !idx.Rules["R2"] || !idx.Profiles["P1"] || idx.Rules["P1"] || !idx.Values["V1"] || idx.Rules["V1"] {
		t.Fatalf("bad index: %+v", idx)
	}
	if !idx.Selected["P1"]["R1"] || idx.Selected["P1"]["R2"] || len(idx.Selected["P2"]) != 0 {
		t.Fatalf("bad profile selections (a select outside a profile must not count): %+v", idx.Selected)
	}
}

func TestTailoringSelectsAdditions(t *testing.T) {
	b, err := Tailoring(TailoringSpec{
		ID: "t", ProfileID: "p", Extends: "base",
		Select:   []string{"rule_b", "rule_a", "rule_a"},
		Deselect: []string{"rule_x"},
	})
	if err != nil {
		t.Fatal(err)
	}
	s := string(b)
	if strings.Count(s, `idref="rule_a" selected="true"`) != 1 || !strings.Contains(s, `idref="rule_b" selected="true"`) {
		t.Errorf("additions not selected once each:\n%s", s)
	}
	if !strings.Contains(s, `idref="rule_x" selected="false"`) {
		t.Errorf("exception not deselected:\n%s", s)
	}
	if _, err := Tailoring(TailoringSpec{ID: "t", ProfileID: "p", Extends: "base", Select: []string{"r"}, Deselect: []string{"r"}}); err == nil {
		t.Error("a rule both selected and deselected must be refused")
	}
}
