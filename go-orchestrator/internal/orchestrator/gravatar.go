package orchestrator

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/ovrride404/osint-orchestrator/internal/models"
)

const defaultGravatarBaseURL = "https://api.gravatar.com/v3"

type GravatarCollector struct {
	baseURL string
	token   string
	client  *http.Client
}

func NewGravatarCollector(token string) *GravatarCollector {
	return &GravatarCollector{
		baseURL: defaultGravatarBaseURL,
		token:   strings.TrimSpace(token),
		client:  &http.Client{Timeout: 15 * time.Second},
	}
}

func (c *GravatarCollector) Name() string { return "gravatar" }

func (c *GravatarCollector) Supports(targetType models.TargetType) bool {
	return targetType == models.TargetEmail
}

func (c *GravatarCollector) Collect(ctx context.Context, target models.Target) models.ModuleResult {
	result := models.ModuleResult{Source: c.Name(), FetchedAt: time.Now()}
	address, err := canonicalEmail(target.Value)
	if err != nil {
		result.Error = "email inválido"
		return result
	}
	hash := sha256.Sum256([]byte(address))
	identifier := hex.EncodeToString(hash[:])
	requestURL, err := url.JoinPath(c.baseURL, "profiles", identifier)
	if err != nil {
		result.Error = err.Error()
		return result
	}
	result.URL = "https://gravatar.com/" + identifier

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, requestURL, nil)
	if err != nil {
		result.Error = err.Error()
		return result
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "Heisenberg-Data/1.0")
	if c.token != "" {
		req.Header.Set("Authorization", "Bearer "+c.token)
	}

	resp, err := c.client.Do(req)
	if err != nil {
		result.Error = "não foi possível consultar o Gravatar"
		return result
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotFound {
		result.Data = []models.EmailProfile{}
		return result
	}
	if resp.StatusCode != http.StatusOK {
		result.Error = fmt.Sprintf("gravatar retornou status %d", resp.StatusCode)
		return result
	}

	var profile gravatarProfile
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&profile); err != nil {
		result.Error = "resposta inválida do Gravatar"
		return result
	}
	public := models.EmailProfile{
		Source: c.Name(), DisplayName: strings.TrimSpace(profile.DisplayName),
		ProfileURL: safeHTTPURL(profile.ProfileURL), AvatarURL: safeHTTPURL(profile.AvatarURL),
		Bio: strings.TrimSpace(profile.Description), Location: strings.TrimSpace(profile.Location),
		Company: strings.TrimSpace(profile.Company), EmailAccountScore: 0.95, Confidence: 0.95,
	}
	if public.ProfileURL == "" {
		public.ProfileURL = result.URL
	}
	for _, account := range profile.VerifiedAccounts {
		accountURL := safeHTTPURL(account.URL)
		if account.IsHidden || accountURL == "" {
			continue
		}
		public.Accounts = append(public.Accounts, models.PublicAccount{
			Service: strings.TrimSpace(account.ServiceType),
			Label:   strings.TrimSpace(account.ServiceLabel),
			URL:     accountURL,
		})
	}
	public.AccountPersonScore = 0.3
	if public.DisplayName != "" {
		public.AccountPersonScore = 0.6
		if public.Location != "" || public.Company != "" || len(public.Accounts) > 0 {
			public.AccountPersonScore = 0.75
		}
	}
	result.Data = []models.EmailProfile{public}
	return result
}

func safeHTTPURL(value string) string {
	parsed, err := url.Parse(strings.TrimSpace(value))
	if err != nil || (parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.Host == "" {
		return ""
	}
	return parsed.String()
}

type gravatarProfile struct {
	DisplayName      string                    `json:"display_name"`
	ProfileURL       string                    `json:"profile_url"`
	AvatarURL        string                    `json:"avatar_url"`
	Description      string                    `json:"description"`
	Location         string                    `json:"location"`
	Company          string                    `json:"company"`
	VerifiedAccounts []gravatarVerifiedAccount `json:"verified_accounts"`
}

type gravatarVerifiedAccount struct {
	ServiceType  string `json:"service_type"`
	ServiceLabel string `json:"service_label"`
	URL          string `json:"url"`
	IsHidden     bool   `json:"is_hidden"`
}
