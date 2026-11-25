// Package oscap evaluates OpenSCAP ARF/XCCDF results against a role's
// Exceptions Register, generates tailoring files, and indexes datastreams.
package oscap

import (
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"slices"
	"sort"
)

type Score struct {
	Pass          bool     `json:"pass"`
	Reason        string   `json:"reason,omitempty"` // why Pass is false
	Percent       float64  `json:"percent"`          // pass / (pass + fail), excepted failures excluded
	Passed        int      `json:"passed"`
	Evaluated     int      `json:"evaluated"`     // pass + fail + excepted (rules that actually ran)
	NotApplicable int      `json:"notApplicable"` // high counts suggest a content/OS mismatch
	Failed        []string `json:"failed"`        // failures NOT covered by an exception -> gate fails
	ExceptedFails []string `json:"exceptedFails"` // failures covered by the Exceptions Register
}

// Evaluate streams the ARF/XCCDF document (can be several MB) and tallies
// <rule-result idref="..."><result>pass|fail|...</result></rule-result>.
// "error" and "unknown" count as failures (fail closed); notselected,
// notchecked and informational are ignored.
func Evaluate(r io.Reader, allowedFail []string) (Score, error) {
	dec := xml.NewDecoder(r)
	var s Score
	var seen int
	for {
		tok, err := dec.Token()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return Score{}, fmt.Errorf("parse arf: %w", err)
		}
		se, ok := tok.(xml.StartElement)
		if !ok || se.Name.Local != "rule-result" {
			continue
		}
		var rr struct {
			IDRef  string `xml:"idref,attr"`
			Result string `xml:"result"`
		}
		if err := dec.DecodeElement(&rr, &se); err != nil {
			return Score{}, fmt.Errorf("parse rule-result: %w", err)
		}
		seen++
		switch rr.Result {
		case "pass", "fixed":
			s.Passed++
		case "fail", "error", "unknown":
			if slices.Contains(allowedFail, rr.IDRef) {
				s.ExceptedFails = append(s.ExceptedFails, rr.IDRef)
			} else {
				s.Failed = append(s.Failed, rr.IDRef)
			}
		case "notapplicable":
			s.NotApplicable++
		}
	}
	if seen == 0 {
		return Score{}, errors.New("arf contained no rule results")
	}
	sort.Strings(s.Failed)
	sort.Strings(s.ExceptedFails)
	s.Evaluated = s.Passed + len(s.Failed) + len(s.ExceptedFails)
	if total := s.Passed + len(s.Failed); total > 0 {
		s.Percent = float64(s.Passed) * 100 / float64(total)
	}
	s.Pass = len(s.Failed) == 0
	if !s.Pass {
		s.Reason = fmt.Sprintf("%d rule(s) failed outside the Exceptions Register", len(s.Failed))
	}
	return s, nil
}

// RequireEvaluated fails the score when too few rules actually ran, which is
// what a datastream that doesn't recognise the OS looks like.
func (s *Score) RequireEvaluated(min int) {
	if s.Evaluated < min {
		s.Pass = false
		s.Reason = fmt.Sprintf("only %d rules evaluated (minimum %d, %d notapplicable): datastream may not match this OS",
			s.Evaluated, min, s.NotApplicable)
	}
}
