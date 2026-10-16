package orchestrator

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/ovrride404/osint-orchestrator/internal/models"
)

const defaultGitHubAPIURL = "https://api.github.com"

type GitHubEmailCollector struct {
	baseURL string
	token   string
	client  *http.Client
}

func NewGitHubEmailCollector(token string) *GitHubEmailCollector {
	return &GitHubEmailCollector{
		baseURL: defaultGitHubAPIURL,
		token:   strings.TrimSpace(token),
		client:  &http.Client{Timeout: 20 * time.Second},
	}
}

func (c *GitHubEmailCollector) Name() string { return "github_email" }

func (c *GitHubEmailCollector) Supports(targetType models.TargetType) bool {
	return targetType == models.TargetEmail
}

func (c *GitHubEmailCollector) Collect(ctx context.Context, target models.Target) models.ModuleResult {
	result := models.ModuleResult{Source: c.Name(), FetchedAt: time.Now()}
	address, err := canonicalEmail(target.Value)
	if err != nil {
		result.Error = "email inválido"
		return result
	}

	profiles := make([]models.EmailProfile, 0, 8)
	seen := make(map[string]struct{})
	if err := c.collectPublicProfiles(ctx, address, &profiles, seen); err != nil {
		result.Error = err.Error()
	}
	if err := c.collectCommits(ctx, address, &profiles, seen); err != nil && result.Error == "" {
		result.Error = err.Error()
	}
	result.Data = profiles
	if len(profiles) > 0 {
		result.Error = ""
	}
	return result
}

func (c *GitHubEmailCollector) collectPublicProfiles(ctx context.Context, address string, profiles *[]models.EmailProfile, seen map[string]struct{}) error {
	endpoint := c.baseURL + "/search/users?q=" + url.QueryEscape(address+" in:email") + "&per_page=5"
	var search githubUserSearch
	if err := c.getJSON(ctx, endpoint, &search); err != nil {
		return err
	}
	for index, item := range search.Items {
		if index >= 3 {
			break
		}
		var profile githubEmailUser
		if err := c.getJSON(ctx, c.baseURL+"/users/"+url.PathEscape(item.Login), &profile); err != nil {
			continue
		}
		if !strings.EqualFold(strings.TrimSpace(profile.Email), address) {
			continue
		}
		profileURL := safeHTTPURL(profile.HTMLURL)
		if profileURL == "" {
			continue
		}
		seen[profileURL] = struct{}{}
		*profiles = append(*profiles, models.EmailProfile{
			Source: c.Name(), Kind: "profile", DisplayName: strings.TrimSpace(profile.Name),
			Username: profile.Login, ProfileURL: profileURL, AvatarURL: safeHTTPURL(profile.AvatarURL),
			Bio: strings.TrimSpace(profile.Bio), Location: strings.TrimSpace(profile.Location),
			Company: strings.TrimSpace(profile.Company), EmailAccountScore: 1,
			AccountPersonScore: scorePublicIdentity(profile.Name, profile.Company, profile.Location), Confidence: 1,
		})
	}
	return nil
}

func (c *GitHubEmailCollector) collectCommits(ctx context.Context, address string, profiles *[]models.EmailProfile, seen map[string]struct{}) error {
	endpoint := c.baseURL + "/search/commits?q=" + url.QueryEscape("author-email:"+address) + "&per_page=10"
	var search githubCommitSearch
	if err := c.getJSON(ctx, endpoint, &search); err != nil {
		return err
	}
	for _, item := range search.Items {
		if !strings.EqualFold(strings.TrimSpace(item.Commit.Author.Email), address) {
			continue
		}
		profileURL := safeHTTPURL(item.HTMLURL)
		kind := "commit"
		username := ""
		confidence := 0.75
		if item.Author != nil && item.Author.Login != "" {
			profileURL = safeHTTPURL(item.Author.HTMLURL)
			kind = "profile"
			username = item.Author.Login
			confidence = 0.9
		}
		if profileURL == "" {
			continue
		}
		if _, exists := seen[profileURL]; exists {
			continue
		}
		seen[profileURL] = struct{}{}
		*profiles = append(*profiles, models.EmailProfile{
			Source: c.Name(), Kind: kind, DisplayName: strings.TrimSpace(item.Commit.Author.Name),
			Username: username, ProfileURL: profileURL, EmailAccountScore: confidence,
			AccountPersonScore: commitPersonScore(strings.TrimSpace(item.Commit.Author.Name), item.Author != nil), Confidence: confidence,
		})
	}
	return nil
}

func scorePublicIdentity(name, company, location string) float64 {
	if strings.TrimSpace(name) == "" {
		return 0.35
	}
	if strings.TrimSpace(company) != "" || strings.TrimSpace(location) != "" {
		return 0.8
	}
	return 0.7
}

func commitPersonScore(name string, linked bool) float64 {
	if name == "" {
		return 0.2
	}
	if linked {
		return 0.65
	}
	return 0.45
}

func (c *GitHubEmailCollector) getJSON(ctx context.Context, endpoint string, destination any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("X-GitHub-Api-Version", "2022-11-28")
	req.Header.Set("User-Agent", "Heisenberg-Data/1.0")
	if c.token != "" {
		req.Header.Set("Authorization", "Bearer "+c.token)
	}
	resp, err := c.client.Do(req)
	if err != nil {
		return fmt.Errorf("GitHub indisponível")
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusForbidden || resp.StatusCode == http.StatusTooManyRequests {
		return fmt.Errorf("limite de requisições do GitHub atingido")
	}
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("GitHub retornou status %d", resp.StatusCode)
	}
	return json.NewDecoder(io.LimitReader(resp.Body, 2<<20)).Decode(destination)
}

type githubEmailUser struct {
	Login     string `json:"login"`
	Name      string `json:"name"`
	Email     string `json:"email"`
	HTMLURL   string `json:"html_url"`
	AvatarURL string `json:"avatar_url"`
	Company   string `json:"company"`
	Location  string `json:"location"`
	Bio       string `json:"bio"`
}

type githubCommitSearch struct {
	Items []struct {
		HTMLURL string `json:"html_url"`
		Commit  struct {
			Author struct {
				Name  string `json:"name"`
				Email string `json:"email"`
			} `json:"author"`
		} `json:"commit"`
		Author *struct {
			Login   string `json:"login"`
			HTMLURL string `json:"html_url"`
		} `json:"author"`
	} `json:"items"`
}
