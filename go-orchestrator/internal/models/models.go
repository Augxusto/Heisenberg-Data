package models

import "time"

// JobStatus representa o estado de uma investigação em andamento.
type JobStatus string

const (
	StatusPending   JobStatus = "pending"
	StatusRunning   JobStatus = "running"
	StatusDone      JobStatus = "done"
	StatusFailed    JobStatus = "failed"
)

// InvestigateRequest é o payload de entrada: o que o usuário quer investigar.
type InvestigateRequest struct {
	Target string `json:"target"` // nome, @handle, e-mail ou URL
}

// ModuleResult é o resultado bruto de um único coletor (web search, scraper, API).
type ModuleResult struct {
	Source    string    `json:"source"`     // ex: "scrapling:linkedin", "hibp", "crtsh"
	URL       string    `json:"url,omitempty"`
	Data      any       `json:"data"`
	FetchedAt time.Time `json:"fetched_at"`
	Error     string    `json:"error,omitempty"`
}

// Finding é um dado já normalizado e deduplicado, pronto pra entrar na correlação.
type Finding struct {
	Type       string    `json:"type"` // ex: "email", "username", "breach", "profile_url"
	Value      string    `json:"value"`
	Sources    []string  `json:"sources"`    // de quais módulos esse finding veio (após dedup)
	Confidence float64   `json:"confidence"` // score simples por enquanto, refina depois
	FetchedAt  time.Time `json:"fetched_at"`
}

// Job representa uma investigação completa, do disparo até o relatório final.
type Job struct {
	ID        string         `json:"id"`
	Target    string         `json:"target"`
	Status    JobStatus      `json:"status"`
	CreatedAt time.Time      `json:"created_at"`
	UpdatedAt time.Time      `json:"updated_at"`
	Raw       []ModuleResult `json:"raw,omitempty"`
	Findings  []Finding      `json:"findings,omitempty"`
	Error     string         `json:"error,omitempty"`
}