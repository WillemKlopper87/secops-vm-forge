package rsyslogmeta

import (
	"strings"
	"testing"
)

func TestQuoteEscapesAndDropsControlChars(t *testing.T) {
	out := string(Render(map[string]string{"forge_owner": "a\"b\\c\nd"}))
	if !strings.Contains(out, `constant(outname="forge_owner" value="a\"b\\cd" format="jsonf")`) {
		t.Fatalf("bad escaping:\n%s", out)
	}
	if strings.Count(out, "{") != 1 || strings.Count(out, "}") != 1 {
		t.Fatalf("unbalanced template:\n%s", out)
	}
}
