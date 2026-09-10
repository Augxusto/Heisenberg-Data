package main

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/ovrride/osint-orchestrator/internal/middleware"
	"github.com/ovrride/osint-orchestrator/internal/orchestrator"
)

func TestPollingDoesNotConsumeInvestigationRateLimit(t *testing.T) {
	handler := newMux(
		orchestrator.New(),
		middleware.NewRateLimiter(2, time.Minute),
	)

	start := func() int {
		req := httptest.NewRequest(http.MethodPost, "/investigate", strings.NewReader(`{"target":"@test-user"}`))
		req.RemoteAddr = "192.0.2.1:1234"
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, req)
		return response.Code
	}

	if status := start(); status != http.StatusAccepted {
		t.Fatalf("primeira investigação retornou %d", status)
	}
	for range 20 {
		req := httptest.NewRequest(http.MethodGet, "/investigate/inexistente/status", nil)
		req.RemoteAddr = "192.0.2.1:1234"
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, req)
		if response.Code != http.StatusNotFound {
			t.Fatalf("polling retornou %d; esperado 404", response.Code)
		}
	}
	if status := start(); status != http.StatusAccepted {
		t.Fatalf("polling consumiu a cota; segunda investigação retornou %d", status)
	}
	if status := start(); status != http.StatusTooManyRequests {
		t.Fatalf("terceira investigação retornou %d; esperado 429", status)
	}
}
