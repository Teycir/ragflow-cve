package handler

// End-to-end HTTP proof for RT-01 (authenticated SSRF via Nace NDI OCR base_url).
//
// This test mounts the real provider/OCR handlers on a Gin router, sends the
// same HTTP requests a user sends to RAGFlow (/api/v1/providers,
// /api/v1/providers/Nace/instances, /api/v1/file/ocr), and observes the
// outbound requests on a local loopback HTTP server. The auth middleware is
// replaced by a stub that sets the same identity the real middleware sets
// after token validation, so no database/Redis/HTTP server setup is needed.

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/gin-gonic/gin"

	"ragflow/internal/common"
	"ragflow/internal/entity"
	modelModule "ragflow/internal/entity/models"
	"ragflow/internal/permission"
	"ragflow/internal/permission/testsupport"
	"ragflow/internal/service"
)

type probeSeenRequest struct {
	Method string
	URI    string
	Body   string
	Auth   string
}

func doProbeJSON(t *testing.T, client *http.Client, method, url string, payload any) (int, map[string]any, string) {
	t.Helper()
	var body io.Reader
	if payload != nil {
		raw, err := json.Marshal(payload)
		if err != nil {
			t.Fatalf("marshal request: %v", err)
		}
		body = bytes.NewReader(raw)
	}
	req, err := http.NewRequest(method, url, body)
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("%s %s: %v", method, url, err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	var decoded map[string]any
	_ = json.Unmarshal(raw, &decoded)
	return resp.StatusCode, decoded, string(raw)
}

func TestZZProbeNaceNDIHTTPE2E(t *testing.T) {
	t.Setenv(common.EnvAllowAnyHost, "false")
	if err := modelModule.InitProviderManager("../../conf/models"); err != nil {
		t.Fatalf("init provider catalog: %v", err)
	}

	// Loopback "internal service". It returns a 2xx job_id to the parse POST,
	// which makes the driver poll (GET) and then delete (DELETE) the job.
	var mu sync.Mutex
	var seen []probeSeenRequest
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		mu.Lock()
		seen = append(seen, probeSeenRequest{
			Method: r.Method,
			URI:    r.RequestURI,
			Body:   string(body),
			Auth:   r.Header.Get("Authorization"),
		})
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		switch r.Method {
		case http.MethodPost:
			_, _ = io.WriteString(w, `{"job_id":"probejob","status":"queued"}`)
		case http.MethodGet:
			_, _ = io.WriteString(w, `{"job_id":"probejob","status":"failed","error":{"code":"probe_failed","message":"PROBE-2XX"}}`)
		case http.MethodDelete:
			_, _ = io.WriteString(w, `{}`)
		default:
			w.WriteHeader(http.StatusForbidden)
			_, _ = io.WriteString(w, `{"error":{"code":"probe_denied","message":"INTERNAL-ONLY-MARKER-9f3a"}}`)
		}
	}))
	defer target.Close()

	if _, _, err := common.AssertURLSafe(target.URL + "/v1"); err == nil {
		t.Fatal("negative control: strict AssertURLSafe must reject a loopback URL")
	} else {
		t.Logf("negative control: strict AssertURLSafe rejects loopback: %v", err)
	}

	// Real database tables and a tenant-owner identity, as after self-registration.
	db := setupProviderHandlerTestDB(t)
	useProviderHandlerTestDB(t, db)
	active := "1"
	for _, row := range []any{
		&entity.User{ID: "user-1", Nickname: "user", Email: "user-1@test.local", IsAuthenticated: "1", IsActive: "1", IsAnonymous: "0"},
		&entity.UserTenant{ID: "ut-1", UserID: "user-1", TenantID: "tenant-1", Role: "owner", InvitedBy: "user-1", Status: &active},
	} {
		if err := db.Create(row).Error; err != nil {
			t.Fatalf("seed %T: %v", row, err)
		}
	}
	if err := testsupport.PrepareEnterprisePermissionFixture(db, "tenant-1", "user-1"); err != nil {
		t.Fatalf("prepare permission fixture: %v", err)
	}

	// Mount the real handlers on the same routes as internal/router/router.go.
	// The middleware stub mirrors setAuthIdentity() after token validation.
	gin.SetMode(gin.TestMode)
	router := gin.New()
	router.Use(func(c *gin.Context) {
		c.Set("user_id", "user-1")
		c.Set("tenant_id", "tenant-1")
		c.Request = c.Request.WithContext(permission.WithIdentity(c.Request.Context(), "user-1", "tenant-1"))
		c.Next()
	})
	h := NewProviderHandler(service.NewUserService(), service.NewModelProviderService(), service.NewModelCallService())
	v1 := router.Group("/api/v1")
	providers := v1.Group("/providers")
	providers.PUT("", h.AddProvider)
	providers.POST("/:provider_id_or_name/instances", h.CreateProviderInstance)
	v1.POST("/file/ocr", h.OCRFile)

	api := httptest.NewServer(router)
	defer api.Close()
	client := api.Client()

	// Step 1: PUT /api/v1/providers {"provider_name":"Nace"}
	_, body, raw := doProbeJSON(t, client, http.MethodPut, api.URL+"/api/v1/providers", map[string]any{"provider_name": "Nace"})
	if code, _ := body["code"].(float64); code != 0 {
		t.Fatalf("AddProvider failed: body=%s", raw)
	}

	// Step 2: POST /api/v1/providers/Nace/instances with the crafted base_url.
	instance := "probe2"
	baseURL := target.URL + "/internal/admin?x=1#"
	_, body, raw = doProbeJSON(t, client, http.MethodPost, api.URL+"/api/v1/providers/Nace/instances", map[string]any{
		"instance_name": instance,
		"api_key":       "sk-test",
		"base_url":      baseURL,
	})
	if code, _ := body["code"].(float64); code != 0 {
		t.Fatalf("CreateProviderInstance failed: body=%s", raw)
	}

	// Step 3: POST /api/v1/file/ocr with the Nace NDI OCR model.
	_, body, raw = doProbeJSON(t, client, http.MethodPost, api.URL+"/api/v1/file/ocr", map[string]any{
		"provider_name": "Nace",
		"instance_name": instance,
		"model_name":    "ndi-parse-low",
		"url":           "https://example.com/a.pdf",
	})
	msg, _ := body["message"].(string)
	if code, _ := body["code"].(float64); code == 0 {
		t.Fatalf("OCRFile unexpectedly succeeded: body=%s", raw)
	}
	if !strings.Contains(msg, "PROBE-2XX") {
		t.Fatalf("OCRFile error did not reflect internal JSON error: body=%s", raw)
	}
	t.Logf("POST /api/v1/file/ocr -> code=%v message=%s", body["code"], msg)

	mu.Lock()
	defer mu.Unlock()
	methods := map[string]bool{}
	for _, req := range seen {
		t.Logf("loopback saw: %s %s auth=%q body=%s", req.Method, req.URI, req.Auth, req.Body)
		if req.URI == "/internal/admin?x=1" {
			methods[req.Method] = true
		}
	}
	for _, m := range []string{http.MethodPost, http.MethodGet, http.MethodDelete} {
		if !methods[m] {
			t.Fatalf("missing %s /internal/admin?x=1 on internal target; seen=%v", m, fmt.Sprint(seen))
		}
	}
}
