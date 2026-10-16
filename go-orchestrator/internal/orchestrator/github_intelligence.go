package orchestrator

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/ovrride404/osint-orchestrator/internal/models"
)

var githubUsernamePattern = regexp.MustCompile(`^[A-Za-z0-9](?:[A-Za-z0-9-]{0,37}[A-Za-z0-9])?$`)

type GitHubIntelligenceCollector struct {
	baseURL string
	token   string
	client  *http.Client
}

func NewGitHubIntelligenceCollector(token string) *GitHubIntelligenceCollector {
	return &GitHubIntelligenceCollector{
		baseURL: defaultGitHubAPIURL,
		token:   strings.TrimSpace(token),
		client:  &http.Client{Timeout: 20 * time.Second},
	}
}

func (c *GitHubIntelligenceCollector) Name() string { return "github_intelligence" }

func (c *GitHubIntelligenceCollector) Supports(targetType models.TargetType) bool {
	return targetType == models.TargetUsername
}

func (c *GitHubIntelligenceCollector) Collect(ctx context.Context, target models.Target) models.ModuleResult {
	now := time.Now()
	result := models.ModuleResult{Source: c.Name(), FetchedAt: now}
	username := strings.TrimPrefix(strings.TrimSpace(target.Value), "@")
	report := models.GitHubIntelligenceReport{Username: username, CheckedAt: now}
	if !githubUsernamePattern.MatchString(username) || strings.Contains(username, "--") {
		result.Error = "username incompatível com o GitHub"
		result.Data = report
		return result
	}

	var profile githubIntelligenceUser
	status, err := c.getJSON(ctx, c.baseURL+"/users/"+url.PathEscape(username), &profile)
	if status == http.StatusNotFound {
		result.Data = report
		return result
	}
	if err != nil {
		result.Error = err.Error()
		result.Data = report
		return result
	}

	report.Found = true
	report.Username = profile.Login
	report.Name = strings.TrimSpace(profile.Name)
	report.ProfileURL = safeHTTPURL(profile.HTMLURL)
	report.AvatarURL = safeHTTPURL(profile.AvatarURL)
	report.Bio = strings.TrimSpace(profile.Bio)
	report.Company = strings.TrimSpace(profile.Company)
	report.Location = strings.TrimSpace(profile.Location)
	report.Blog = normalizePublicURL(profile.Blog)
	report.Followers = profile.Followers
	report.Following = profile.Following
	report.PublicRepos = profile.PublicRepos
	report.CreatedAt = profile.CreatedAt
	report.UpdatedAt = profile.UpdatedAt

	c.collectOrganizations(ctx, username, &report)
	c.collectRepositories(ctx, username, &report)
	c.collectSSHKeys(ctx, username, "ssh", "/keys", &report)
	c.collectSSHKeys(ctx, username, "ssh_signing", "/ssh_signing_keys", &report)
	c.collectGPGKeys(ctx, username, &report)
	c.collectCommitSignatures(ctx, username, &report)
	result.URL = report.ProfileURL
	result.Data = report
	return result
}

func (c *GitHubIntelligenceCollector) collectOrganizations(ctx context.Context, username string, report *models.GitHubIntelligenceReport) {
	var items []githubIntelligenceOrganization
	_, err := c.getJSON(ctx, c.baseURL+"/users/"+url.PathEscape(username)+"/orgs?per_page=20", &items)
	if err != nil {
		report.ObservedErrors = append(report.ObservedErrors, "organizações: "+err.Error())
		return
	}
	for _, item := range items {
		organizationURL := safeHTTPURL(item.HTMLURL)
		if organizationURL == "" && item.Login != "" {
			organizationURL = safeHTTPURL("https://github.com/" + item.Login)
		}
		report.Organizations = append(report.Organizations, models.GitHubOrganization{
			Login: item.Login, URL: organizationURL, AvatarURL: safeHTTPURL(item.AvatarURL),
			Description: strings.TrimSpace(item.Description),
		})
	}
}

func (c *GitHubIntelligenceCollector) collectRepositories(ctx context.Context, username string, report *models.GitHubIntelligenceReport) {
	var items []githubIntelligenceRepository
	endpoint := c.baseURL + "/users/" + url.PathEscape(username) + "/repos?type=owner&sort=updated&direction=desc&per_page=20"
	_, err := c.getJSON(ctx, endpoint, &items)
	if err != nil {
		report.ObservedErrors = append(report.ObservedErrors, "repositórios: "+err.Error())
		return
	}
	report.Languages = make(map[string]int)
	for _, item := range items {
		repository := models.GitHubRepository{
			Name: item.Name, FullName: item.FullName, URL: safeHTTPURL(item.HTMLURL),
			Description: strings.TrimSpace(item.Description), Language: strings.TrimSpace(item.Language),
			Stars: item.StargazersCount, Forks: item.ForksCount, Fork: item.Fork, Archived: item.Archived,
			CreatedAt: item.CreatedAt, UpdatedAt: item.UpdatedAt,
		}
		report.Repositories = append(report.Repositories, repository)
		if repository.Language != "" && !repository.Fork {
			report.Languages[repository.Language]++
		}
	}
	if len(report.Languages) == 0 {
		report.Languages = nil
	}
}

func (c *GitHubIntelligenceCollector) collectSSHKeys(ctx context.Context, username, kind, path string, report *models.GitHubIntelligenceReport) {
	var items []githubIntelligenceSSHKey
	_, err := c.getJSON(ctx, c.baseURL+"/users/"+url.PathEscape(username)+path+"?per_page=30", &items)
	if err != nil {
		report.ObservedErrors = append(report.ObservedErrors, kind+": "+err.Error())
		return
	}
	for _, item := range items {
		fingerprint := sshFingerprint(item.Key)
		if fingerprint == "" {
			fingerprint = fmt.Sprintf("github-key:%d", item.ID)
		}
		report.Keys = append(report.Keys, models.GitHubPublicKey{
			Kind: kind, ID: item.ID, Fingerprint: fingerprint, CreatedAt: item.CreatedAt,
		})
	}
}

func (c *GitHubIntelligenceCollector) collectGPGKeys(ctx context.Context, username string, report *models.GitHubIntelligenceReport) {
	var items []githubIntelligenceGPGKey
	_, err := c.getJSON(ctx, c.baseURL+"/users/"+url.PathEscape(username)+"/gpg_keys?per_page=30", &items)
	if err != nil {
		report.ObservedErrors = append(report.ObservedErrors, "gpg: "+err.Error())
		return
	}
	for _, item := range items {
		fingerprint := strings.ToUpper(strings.TrimSpace(item.KeyID))
		if fingerprint == "" {
			fingerprint = fmt.Sprintf("github-gpg:%d", item.ID)
		}
		report.Keys = append(report.Keys, models.GitHubPublicKey{
			Kind: "gpg", ID: item.ID, Fingerprint: fingerprint, CreatedAt: item.CreatedAt,
			ExpiresAt: item.ExpiresAt, Revoked: item.Revoked,
		})
	}
}

func (c *GitHubIntelligenceCollector) collectCommitSignatures(ctx context.Context, username string, report *models.GitHubIntelligenceReport) {
	repositories := make([]models.GitHubRepository, 0, 3)
	for _, repository := range report.Repositories {
		if repository.Fork || repository.Archived || repository.FullName == "" {
			continue
		}
		repositories = append(repositories, repository)
		if len(repositories) == 3 {
			break
		}
	}
	for _, repository := range repositories {
		var commits []githubIntelligenceCommit
		endpoint := c.baseURL + "/repos/" + repository.FullName + "/commits?author=" + url.QueryEscape(username) + "&per_page=5"
		_, err := c.getJSON(ctx, endpoint, &commits)
		if err != nil {
			report.ObservedErrors = append(report.ObservedErrors, "commits "+repository.FullName+": "+err.Error())
			continue
		}
		for _, item := range commits {
			entry := models.GitHubCommitSignature{
				Repository: repository.FullName, SHA: shortSHA(item.SHA), URL: safeHTTPURL(item.HTMLURL),
				Verified: item.Commit.Verification.Verified, Reason: item.Commit.Verification.Reason,
				Date: item.Commit.Committer.Date,
			}
			report.CommitSignatures = append(report.CommitSignatures, entry)
			if entry.Verified {
				report.VerifiedCommits++
			} else {
				report.UnverifiedCommits++
			}
		}
	}
	sort.SliceStable(report.CommitSignatures, func(i, j int) bool {
		return report.CommitSignatures[i].Date > report.CommitSignatures[j].Date
	})
}

func (c *GitHubIntelligenceCollector) getJSON(ctx context.Context, endpoint string, destination any) (int, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return 0, err
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("X-GitHub-Api-Version", "2022-11-28")
	req.Header.Set("User-Agent", "Heisenberg-Data/1.0")
	if c.token != "" {
		req.Header.Set("Authorization", "Bearer "+c.token)
	}
	resp, err := c.client.Do(req)
	if err != nil {
		return 0, fmt.Errorf("GitHub indisponível")
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusForbidden || resp.StatusCode == http.StatusTooManyRequests {
		return resp.StatusCode, fmt.Errorf("limite público atingido")
	}
	if resp.StatusCode != http.StatusOK {
		return resp.StatusCode, fmt.Errorf("status %d", resp.StatusCode)
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 4<<20)).Decode(destination); err != nil {
		return resp.StatusCode, fmt.Errorf("resposta inválida do GitHub")
	}
	return resp.StatusCode, nil
}

func sshFingerprint(publicKey string) string {
	parts := strings.Fields(publicKey)
	if len(parts) < 2 {
		return ""
	}
	decoded, err := base64.StdEncoding.DecodeString(parts[1])
	if err != nil {
		return ""
	}
	digest := sha256.Sum256(decoded)
	return "SHA256:" + base64.RawStdEncoding.EncodeToString(digest[:])
}

func normalizePublicURL(value string) string {
	value = strings.TrimSpace(value)
	if value == "" {
		return ""
	}
	if !strings.Contains(value, "://") {
		value = "https://" + value
	}
	return safeHTTPURL(value)
}

func shortSHA(value string) string {
	if len(value) > 12 {
		return value[:12]
	}
	return value
}

type githubIntelligenceUser struct {
	Login       string `json:"login"`
	Name        string `json:"name"`
	HTMLURL     string `json:"html_url"`
	AvatarURL   string `json:"avatar_url"`
	Bio         string `json:"bio"`
	Company     string `json:"company"`
	Location    string `json:"location"`
	Blog        string `json:"blog"`
	Followers   int    `json:"followers"`
	Following   int    `json:"following"`
	PublicRepos int    `json:"public_repos"`
	CreatedAt   string `json:"created_at"`
	UpdatedAt   string `json:"updated_at"`
}

type githubIntelligenceOrganization struct {
	Login       string `json:"login"`
	HTMLURL     string `json:"html_url"`
	AvatarURL   string `json:"avatar_url"`
	Description string `json:"description"`
}

type githubIntelligenceRepository struct {
	Name            string `json:"name"`
	FullName        string `json:"full_name"`
	HTMLURL         string `json:"html_url"`
	Description     string `json:"description"`
	Language        string `json:"language"`
	StargazersCount int    `json:"stargazers_count"`
	ForksCount      int    `json:"forks_count"`
	Fork            bool   `json:"fork"`
	Archived        bool   `json:"archived"`
	CreatedAt       string `json:"created_at"`
	UpdatedAt       string `json:"updated_at"`
}

type githubIntelligenceSSHKey struct {
	ID        int64  `json:"id"`
	Key       string `json:"key"`
	CreatedAt string `json:"created_at"`
}

type githubIntelligenceGPGKey struct {
	ID        int64  `json:"id"`
	KeyID     string `json:"key_id"`
	CreatedAt string `json:"created_at"`
	ExpiresAt string `json:"expires_at"`
	Revoked   bool   `json:"revoked"`
}

type githubIntelligenceCommit struct {
	SHA     string `json:"sha"`
	HTMLURL string `json:"html_url"`
	Commit  struct {
		Committer struct {
			Date string `json:"date"`
		} `json:"committer"`
		Verification struct {
			Verified bool   `json:"verified"`
			Reason   string `json:"reason"`
		} `json:"verification"`
	} `json:"commit"`
}
