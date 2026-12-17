package service

import (
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"ragflow/internal/common"
	modelModule "ragflow/internal/entity/models"
)

func TestZZProbeNaceNDIServiceE2E(t *testing.T) {
	t.Setenv(common.EnvAllowAnyHost, "false")
	if err := modelModule.InitProviderManager("../../conf/models"); err != nil {
		t.Fatalf("init provider catalog: %v", err)
	}

	var mu sync.Mutex
	var seen []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		mu.Lock()
		seen = append(seen, fmt.Sprintf("%s %s body=%s", r.Method, r.RequestURI, string(body)))
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/internal/admin":
			_, _ = io.WriteString(w, `{"job_id":"probejob","status":"queued"}`)
		case r.Method == http.MethodGet && r.URL.Path == "/internal/admin":
			_, _ = io.WriteString(w, `{"job_id":"probejob","status":"failed","error":{"code":"probe_failed","message":"PROBE-2XX"}}`)
		case r.Method == http.MethodDelete && r.URL.Path == "/internal/admin":
			_, _ = io.WriteString(w, `{}`)
		default:
			w.WriteHeader(http.StatusForbidden)
			_, _ = io.WriteString(w, `{"error":{"code":"probe_denied","message":"INTERNAL-ONLY-MARKER-9f3a"}}`)
		}
	}))
	defer srv.Close()

	if _, _, err := common.AssertURLSafe(srv.URL + "/v1"); err == nil {
		t.Fatal("strict SSRF guard unexpectedly accepted loopback URL")
	} else {
		t.Logf("negative control: strict AssertURLSafe rejects loopback: %v", err)
	}

	db := setupModelProviderServiceTestDB(t)
	useModelProviderServiceTestDB(t, db)
	ctx := serviceTestContext(t, "user-1", "user-1")

	providerSvc := NewModelProviderService()
	if code, err := providerSvc.AddModelProvider(ctx, "Nace"); err != nil {
		t.Fatalf("AddModelProvider: code=%v err=%v", code, err)
	}
	if code, err := providerSvc.CreateProviderInstance(ctx, "Nace", "probe", "sk-test", srv.URL+"/v1", "", nil); err != nil {
		t.Fatalf("CreateProviderInstance: code=%v err=%v", code, err)
	}
	// Fragment in base_url hides the driver-appended suffix, so the HTTP path/query is attacker-chosen.
	if code, err := providerSvc.CreateProviderInstance(ctx, "Nace", "probe2", "sk-test", srv.URL+"/internal/admin?x=1#", "", nil); err != nil {
		t.Fatalf("CreateProviderInstance probe2: code=%v err=%v", code, err)
	}

	callSvc := NewModelCallService()
	link := "https://example.com/a.pdf"

	_, code, err := callSvc.OCRFile(ctx, "ndi-parse-low@probe@Nace", nil, &link, nil)
	if err == nil || !strings.Contains(err.Error(), "INTERNAL-ONLY-MARKER-9f3a") {
		t.Fatalf("probe: error did not leak internal body; code=%v err=%v", code, err)
	}
	t.Logf("ndi-parse-low@probe@Nace -> code=%v err=%v", code, err)

	_, code, err = callSvc.OCRFile(ctx, "ndi-parse-low@probe2@Nace", nil, &link, nil)
	if err == nil || !strings.Contains(err.Error(), "PROBE-2XX") {
		t.Fatalf("probe2: expected polled job failure; code=%v err=%v", code, err)
	}
	t.Logf("ndi-parse-low@probe2@Nace -> code=%v err=%v", code, err)

	mu.Lock()
	defer mu.Unlock()
	for _, s := range seen {
		t.Logf("loopback saw: %s", s)
	}
	methods := map[string]bool{}
	for _, s := range seen {
		if strings.Contains(s, "/internal/admin?x=1") {
			methods[strings.Fields(s)[0]] = true
		}
	}
	for _, m := range []string{"POST", "GET", "DELETE"} {
		if !methods[m] {
			t.Fatalf("missing %s request on attacker-chosen internal path; seen=%v", m, seen)
		}
	}
}
