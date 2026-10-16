package orchestrator

import (
	"context"
	"encoding/json"
	"fmt"
	"html"
	"io"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"time"

	"github.com/ovrride404/osint-orchestrator/internal/models"
)

const stackOverflowResponseLimit = 2 << 20

type StackOverflowCollector struct {
	baseURL string
	key     string
	client  *http.Client
}

func NewStackOverflowCollector(key string) *StackOverflowCollector {
	return &StackOverflowCollector{
		baseURL: "https://api.stackexchange.com",
		key:     strings.TrimSpace(key),
		client: &http.Client{
			Timeout: 15 * time.Second,
			CheckRedirect: func(req *http.Request, via []*http.Request) error {
				if len(via) >= 4 || (len(via) > 0 && !strings.EqualFold(req.URL.Hostname(), via[0].URL.Hostname())) {
					return http.ErrUseLastResponse
				}
				return nil
			},
		},
	}
}

func (c *StackOverflowCollector) Name() string { return "stack_overflow" }

func (c *StackOverflowCollector) Supports(targetType models.TargetType) bool {
	return targetType == models.TargetUsername
}

func (c *StackOverflowCollector) Collect(ctx context.Context, target models.Target) models.ModuleResult {
	now := time.Now()
	query := strings.TrimPrefix(strings.TrimSpace(target.Value), "@")
	report := models.StackOverflowReport{Query: query, Status: "not_found", CheckedAt: now}
	result := models.ModuleResult{Source: c.Name(), FetchedAt: now, Data: report}
	if !packageUsernamePattern.MatchString(query) {
		result.Error = "username incompatível com a busca do Stack Overflow"
		report.Status = "error"
		result.Data = report
		return result
	}

	parameters := url.Values{}
	parameters.Set("site", "stackoverflow")
	parameters.Set("inname", query)
	parameters.Set("pagesize", "20")
	parameters.Set("page", "1")
	parameters.Set("order", "desc")
	parameters.Set("sort", "reputation")
	if c.key != "" {
		parameters.Set("key", c.key)
	}
	endpoint := strings.TrimRight(c.baseURL, "/") + "/2.3/users?" + parameters.Encode()
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		result.Error = "não foi possível preparar a consulta"
		report.Status = "error"
		result.Data = report
		return result
	}
	request.Header.Set("Accept", "application/json")
	request.Header.Set("User-Agent", "Heisenberg-Data/1.0 (public OSINT research)")
	response, err := c.client.Do(request)
	if err != nil {
		result.Error = "Stack Overflow indisponível"
		report.Status = "error"
		result.Data = report
		return result
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		result.Error = fmt.Sprintf("Stack Overflow respondeu com status %d", response.StatusCode)
		report.Status = "error"
		result.Data = report
		return result
	}
	body, err := io.ReadAll(io.LimitReader(response.Body, stackOverflowResponseLimit+1))
	if err != nil || len(body) > stackOverflowResponseLimit {
		result.Error = "resposta inválida do Stack Overflow"
		report.Status = "error"
		result.Data = report
		return result
	}
	var apiResponse stackOverflowUsersResponse
	if err := json.Unmarshal(body, &apiResponse); err != nil {
		result.Error = "resposta inválida do Stack Overflow"
		report.Status = "error"
		result.Data = report
		return result
	}

	report.QuotaRemaining = apiResponse.QuotaRemaining
	report.BackoffSeconds = apiResponse.Backoff
	for _, item := range apiResponse.Items {
		matchType, reason, confidence := stackOverflowMatch(item, query)
		if matchType == "" || item.UserID <= 0 {
			continue
		}
		report.Profiles = append(report.Profiles, models.StackOverflowProfile{
			UserID: item.UserID, DisplayName: html.UnescapeString(strings.TrimSpace(item.DisplayName)),
			ProfileURL: safeHTTPURL(item.Link), WebsiteURL: safeHTTPURL(item.WebsiteURL),
			ProfileImage: safeHTTPURL(item.ProfileImage), Reputation: item.Reputation,
			BadgesGold: item.BadgeCounts.Gold, BadgesSilver: item.BadgeCounts.Silver, BadgesBronze: item.BadgeCounts.Bronze,
			CreatedAt: unixTimeString(item.CreationDate), LastAccessAt: unixTimeString(item.LastAccessDate),
			MatchType: matchType, MatchReason: reason, Confidence: confidence,
		})
	}
	sort.SliceStable(report.Profiles, func(i, j int) bool {
		if report.Profiles[i].Confidence == report.Profiles[j].Confidence {
			return report.Profiles[i].Reputation > report.Profiles[j].Reputation
		}
		return report.Profiles[i].Confidence > report.Profiles[j].Confidence
	})
	if len(report.Profiles) > 0 {
		report.Status = "found"
		result.URL = report.Profiles[0].ProfileURL
	}
	result.Data = report
	return result
}

func stackOverflowMatch(item stackOverflowUser, query string) (string, string, float64) {
	if externalProfileMatchesUsername(item.WebsiteURL, query) {
		return "linked_profile", "link público aponta para o mesmo username", 0.9
	}
	if strings.EqualFold(strings.TrimSpace(html.UnescapeString(item.DisplayName)), query) {
		return "exact_display_name", "nome de exibição idêntico", 0.55
	}
	return "", "", 0
}

func externalProfileMatchesUsername(rawURL, username string) bool {
	parsed, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil || parsed.Scheme != "https" {
		return false
	}
	host := strings.ToLower(parsed.Hostname())
	if host != "github.com" && host != "gitlab.com" && host != "codeberg.org" {
		return false
	}
	parts := strings.Split(strings.Trim(parsed.Path, "/"), "/")
	return len(parts) == 1 && strings.EqualFold(parts[0], username)
}

func unixTimeString(value int64) string {
	if value <= 0 {
		return ""
	}
	return time.Unix(value, 0).UTC().Format(time.RFC3339)
}

type stackOverflowUsersResponse struct {
	Items          []stackOverflowUser `json:"items"`
	Backoff        int                 `json:"backoff"`
	QuotaRemaining int                 `json:"quota_remaining"`
}

type stackOverflowUser struct {
	UserID         int64  `json:"user_id"`
	DisplayName    string `json:"display_name"`
	Link           string `json:"link"`
	WebsiteURL     string `json:"website_url"`
	ProfileImage   string `json:"profile_image"`
	Reputation     int64  `json:"reputation"`
	CreationDate   int64  `json:"creation_date"`
	LastAccessDate int64  `json:"last_access_date"`
	BadgeCounts    struct {
		Gold   int `json:"gold"`
		Silver int `json:"silver"`
		Bronze int `json:"bronze"`
	} `json:"badge_counts"`
}
