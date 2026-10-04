package middleware

import (
	"net/http/httptest"
	"testing"
	"time"
)

func TestClientIPIgnoresForwardedHeaderFromUntrustedPeer(t *testing.T) {
	limiter := NewRateLimiter(10, time.Minute)
	request := httptest.NewRequest("GET", "/", nil)
	request.RemoteAddr = "198.51.100.20:1234"
	request.Header.Set("X-Forwarded-For", "203.0.113.99")

	if got := limiter.clientIP(request); got != "198.51.100.20" {
		t.Fatalf("IP = %q; esperado IP do remetente", got)
	}
}

func TestClientIPUsesForwardedChainOnlyThroughTrustedProxies(t *testing.T) {
	limiter, err := NewRateLimiterWithTrustedProxies(10, time.Minute, []string{"10.0.0.0/8", "192.0.2.10"})
	if err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest("GET", "/", nil)
	request.RemoteAddr = "10.0.0.5:1234"
	request.Header.Set("X-Forwarded-For", "198.51.100.30, 192.0.2.10")

	if got := limiter.clientIP(request); got != "198.51.100.30" {
		t.Fatalf("IP = %q; esperado primeiro cliente não confiável", got)
	}
}

func TestTrustedProxyConfigurationRejectsInvalidEntries(t *testing.T) {
	if _, err := NewRateLimiterWithTrustedProxies(10, time.Minute, []string{"proxy.example"}); err == nil {
		t.Fatal("proxy sem IP ou CIDR deveria ser rejeitado")
	}
}
