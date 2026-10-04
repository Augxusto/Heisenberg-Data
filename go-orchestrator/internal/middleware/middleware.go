// Package middleware traz as proteções básicas antes de expor o
// orquestrador publicamente: autenticação simples por API key e rate
// limiting por IP. Sem isso, qualquer pessoa na internet poderia usar sua
// VPS como proxy anônimo de scraping -- gastando sua banda e fazendo
// requisições pra terceiros em seu nome.
package middleware

import (
	"net"
	"net/http"
	"sync"
	"time"
)

// APIKeyAuth exige um header X-API-Key batendo com expectedKey. Se
// expectedKey vier vazio, o middleware não faz nada -- útil pra
// desenvolvimento local sem precisar configurar chave nenhuma.
func APIKeyAuth(expectedKey string, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if expectedKey == "" {
			next.ServeHTTP(w, r)
			return
		}

		// /health fica sempre público -- é usado por health checks de
		// infraestrutura (load balancer, monitoramento) que não têm a chave.
		if r.URL.Path == "/health" {
			next.ServeHTTP(w, r)
			return
		}

		got := r.Header.Get("X-API-Key")
		if got == "" || got != expectedKey {
			http.Error(w, `{"error":"API key inválida ou ausente"}`, http.StatusUnauthorized)
			return
		}

		next.ServeHTTP(w, r)
	})
}

// RateLimiter é um limitador simples por IP, baseado em janela fixa (fixed
// window). Não é tão preciso quanto token bucket, mas é fácil de entender
// e suficiente pra proteger contra abuso básico -- sem precisar de
// dependência externa (ex: golang.org/x/time/rate) ou Redis.
type RateLimiter struct {
	mu       sync.Mutex
	requests map[string]*window
	limit    int
	interval time.Duration
}

type window struct {
	count     int
	resetTime time.Time
}

// NewRateLimiter cria um limitador que permite até `limit` requisições por
// `interval`, por IP.
func NewRateLimiter(limit int, interval time.Duration) *RateLimiter {
	rl := &RateLimiter{
		requests: make(map[string]*window),
		limit:    limit,
		interval: interval,
	}

	// limpeza periódica pra não vazar memória com IPs antigos
	go rl.cleanupLoop()

	return rl
}

func (rl *RateLimiter) allow(ip string) bool {
	rl.mu.Lock()
	defer rl.mu.Unlock()

	now := time.Now()
	w, exists := rl.requests[ip]

	if !exists || now.After(w.resetTime) {
		rl.requests[ip] = &window{count: 1, resetTime: now.Add(rl.interval)}
		return true
	}

	if w.count >= rl.limit {
		return false
	}

	w.count++
	return true
}

func (rl *RateLimiter) cleanupLoop() {
	ticker := time.NewTicker(5 * time.Minute)
	defer ticker.Stop()

	for range ticker.C {
		rl.mu.Lock()
		now := time.Now()
		for ip, w := range rl.requests {
			if now.After(w.resetTime) {
				delete(rl.requests, ip)
			}
		}
		rl.mu.Unlock()
	}
}

// Middleware aplica o rate limit por IP de origem da requisição.
func (rl *RateLimiter) Middleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/health" {
			next.ServeHTTP(w, r)
			return
		}

		ip := clientIP(r)

		if !rl.allow(ip) {
			w.Header().Set("Retry-After", "60")
			http.Error(w, `{"error":"limite de requisições excedido, tente novamente em instantes"}`, http.StatusTooManyRequests)
			return
		}

		next.ServeHTTP(w, r)
	})
}

// clientIP extrai o IP real do cliente. Se a VPS estiver atrás de um proxy
// reverso (Caddy, nginx), confia em X-Forwarded-For; senão usa
// RemoteAddr diretamente.
func clientIP(r *http.Request) string {
	if fwd := r.Header.Get("X-Forwarded-For"); fwd != "" {
		return fwd
	}

	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}
