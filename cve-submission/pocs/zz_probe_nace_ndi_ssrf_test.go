package models

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"ragflow/internal/common"
)

func TestZZProbeNaceNDILoopbackAndErrorLeak(t *testing.T) {
	t.Setenv(common.EnvAllowAnyHost, "false")
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusForbidden)
		_, _ = io.WriteString(w, `{"error":{"code":"probe_denied","message":"INTERNAL-ONLY-MARKER-9f3a"}}`)
	}))
	defer srv.Close()

	driver := NewNaceModel(map[string]string{"default": srv.URL + "/v1"}, URLSuffix{Models: "models", OCR: "documents/parse"})
	key, model, link := "probe-key", "ndi-parse-low", "https://example.com/a.pdf"
	_, err := driver.OCRFile(context.Background(), &model, nil, &link, &APIConfig{ApiKey: &key}, nil, nil)
	if hits.Load() == 0 {
		t.Fatalf("loopback server was not hit; err=%v", err)
	}
	if err == nil || !strings.Contains(err.Error(), "INTERNAL-ONLY-MARKER-9f3a") {
		t.Fatalf("error did not leak internal body; err=%v", err)
	}
	t.Logf("hits=%d err=%v", hits.Load(), err)
}
