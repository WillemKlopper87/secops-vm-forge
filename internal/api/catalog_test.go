package api_test

import (
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"
)

var maint = who{"maint@corp.io", "catalog-maintainer", "platform"}

func catalogReq() map[string]any {
	return map[string]any{"toolName": "Terraform CLI", "moduleId": "terraform-19", "version": "1.9.8",
		"homepage": "https://www.terraform.io", "roles": []string{"developer"},
		"justification": "Platform team manages lab infrastructure with Terraform."}
}

func TestCatalogRequestsFlow(t *testing.T) {
	e := newServer(t)
	code, out := e.do(t, devA, "POST", "/api/v1/catalog/requests", catalogReq())
	if code != http.StatusCreated {
		t.Fatalf("submit: %d %v", code, out)
	}
	id := fmt.Sprint(int64(out["id"].(float64)))

	bad := catalogReq()
	bad["moduleId"], bad["homepage"] = "docker-ce", "http://insecure"
	if code, out := e.do(t, devA, "POST", "/api/v1/catalog/requests", bad); code != http.StatusUnprocessableEntity || !strings.Contains(out["error"].(string), "https") {
		t.Fatalf("bad request: %d %v", code, out)
	}
	bad = catalogReq()
	bad["moduleId"] = "docker-ce"
	if code, _ := e.do(t, devA, "POST", "/api/v1/catalog/requests", bad); code != http.StatusConflict {
		t.Fatalf("existing module: %d", code)
	}

	// Others see only their own; maintainers see all.
	if _, list := e.doList(t, devB, "/api/v1/catalog/requests"); len(list) != 0 {
		t.Fatalf("other user sees: %v", list)
	}
	if _, list := e.doList(t, maint, "/api/v1/catalog/requests"); len(list) != 1 {
		t.Fatalf("maintainer sees: %v", list)
	}

	// Spec export is maintainer-only and is valid forge-scaffold input.
	if code, _ := e.do(t, devA, "GET", "/api/v1/catalog/requests/"+id+"/spec", nil); code != http.StatusForbidden {
		t.Fatalf("requester exporting spec: %d", code)
	}
	req, _ := http.NewRequest("GET", e.ts.URL+"/api/v1/catalog/requests/"+id+"/spec", nil)
	req.Header.Set("X-Forge-Dev-User", maint.user)
	req.Header.Set("X-Forge-Dev-Roles", maint.roles)
	resp, _ := http.DefaultClient.Do(req)
	spec, _ := io.ReadAll(resp.Body)
	for _, want := range []string{"id: terraform-19", "version: 1.9.8", "- ubuntu-24.04", "- rocky-9", "portalRequestId: " + id, "requestedBy: a.van.der.merwe@corp.io"} {
		if !strings.Contains(string(spec), want) {
			t.Errorf("spec missing %q:\n%s", want, spec)
		}
	}

	if code, _ := e.do(t, maint, "POST", "/api/v1/catalog/requests/"+id+"/status", map[string]any{"status": "rejected"}); code != http.StatusBadRequest {
		t.Fatalf("reject without note: %d", code)
	}
	if code, _ := e.do(t, maint, "POST", "/api/v1/catalog/requests/"+id+"/status", map[string]any{"status": "scaffolded", "prUrl": "javascript:alert(1)"}); code != http.StatusBadRequest {
		t.Fatalf("non-https PR link: %d", code)
	}
	if code, _ := e.do(t, devA, "POST", "/api/v1/catalog/requests/"+id+"/status", map[string]any{"status": "added"}); code != http.StatusForbidden {
		t.Fatalf("requester setting status: %d", code)
	}
	if code, _ := e.do(t, maint, "POST", "/api/v1/catalog/requests/"+id+"/status", map[string]any{"status": "scaffolded", "prUrl": "https://git.corp/forge/pull/42"}); code != http.StatusAccepted {
		t.Fatalf("maintainer status: %d", code)
	}

	// Portal page: requester sees status and PR link; form re-renders errors escaped.
	_, body := e.page(t, devA, "GET", "/catalog", nil)
	if !strings.Contains(body, "scaffolded") || !strings.Contains(body, "https://git.corp/forge/pull/42") || strings.Contains(body, "Download spec") {
		t.Fatal("requester catalog page wrong")
	}
	_, body = e.page(t, maint, "GET", "/catalog", nil)
	if !strings.Contains(body, "Download spec") {
		t.Fatal("maintainer controls missing")
	}
	form := url.Values{"toolName": {"<script>x</script>"}, "moduleId": {"Bad ID"}, "version": {"1"}, "homepage": {"https://x.io"}, "justification": {"short"}}
	r, body := e.page(t, devA, "POST", "/catalog", form)
	if r.StatusCode != http.StatusUnprocessableEntity || strings.Contains(body, "<script>x</script>") {
		t.Fatalf("form error page: %d", r.StatusCode)
	}
}
