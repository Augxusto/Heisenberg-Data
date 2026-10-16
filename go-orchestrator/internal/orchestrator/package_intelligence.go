package orchestrator

import (
	"context"
	"encoding/json"
	"fmt"
	"html"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/ovrride404/osint-orchestrator/internal/models"
)

const packageResponseLimit = 4 << 20

var (
	packageUsernamePattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)
	pypiSnippetPattern     = regexp.MustCompile(`(?is)<a\b[^>]*class=["'][^"']*\bpackage-snippet\b[^"']*["'][^>]*>.*?</a>`)
	hrefPattern            = regexp.MustCompile(`(?is)\bhref=["']([^"']+)["']`)
	pypiProjectPathPattern = regexp.MustCompile(`(?i)^/project/([^/]+)/?$`)
)

type PackageIntelligenceCollector struct {
	npmBaseURL    string
	pypiBaseURL   string
	cratesBaseURL string
	client        *http.Client
}

func NewPackageIntelligenceCollector() *PackageIntelligenceCollector {
	return &PackageIntelligenceCollector{
		npmBaseURL:    "https://registry.npmjs.org",
		pypiBaseURL:   "https://pypi.org",
		cratesBaseURL: "https://crates.io",
		client: &http.Client{
			Timeout: 20 * time.Second,
			CheckRedirect: func(req *http.Request, via []*http.Request) error {
				if len(via) >= 4 || (len(via) > 0 && !strings.EqualFold(req.URL.Hostname(), via[0].URL.Hostname())) {
					return http.ErrUseLastResponse
				}
				return nil
			},
		},
	}
}

func (c *PackageIntelligenceCollector) Name() string { return "package_intelligence" }

func (c *PackageIntelligenceCollector) Supports(targetType models.TargetType) bool {
	return targetType == models.TargetUsername
}

func (c *PackageIntelligenceCollector) Collect(ctx context.Context, target models.Target) models.ModuleResult {
	now := time.Now()
	username := strings.TrimPrefix(strings.TrimSpace(target.Value), "@")
	report := models.PackageIntelligenceReport{Username: username, CheckedAt: now}
	result := models.ModuleResult{Source: c.Name(), FetchedAt: now, Data: report}
	if !packageUsernamePattern.MatchString(username) {
		result.Error = "username incompatível com registros de pacotes"
		return result
	}

	type registryResult struct {
		packages []models.PublicPackage
		status   models.PackageRegistryStatus
	}
	results := make(chan registryResult, 3)
	var wait sync.WaitGroup
	wait.Add(3)
	go func() {
		defer wait.Done()
		packages, status := c.collectNPM(ctx, username)
		results <- registryResult{packages: packages, status: status}
	}()
	go func() {
		defer wait.Done()
		packages, status := c.collectPyPI(ctx, username)
		results <- registryResult{packages: packages, status: status}
	}()
	go func() {
		defer wait.Done()
		packages, status := c.collectCrates(ctx, username)
		results <- registryResult{packages: packages, status: status}
	}()
	wait.Wait()
	close(results)

	for registry := range results {
		report.Packages = append(report.Packages, registry.packages...)
		report.Registries = append(report.Registries, registry.status)
		if registry.status.Error != "" {
			report.ObservedErrors = append(report.ObservedErrors, registry.status.Registry+": "+registry.status.Error)
		}
	}
	sort.SliceStable(report.Packages, func(i, j int) bool {
		leftRegistry := strings.ToLower(report.Packages[i].Registry)
		rightRegistry := strings.ToLower(report.Packages[j].Registry)
		if leftRegistry == rightRegistry {
			return strings.ToLower(report.Packages[i].Name) < strings.ToLower(report.Packages[j].Name)
		}
		return leftRegistry < rightRegistry
	})
	sort.SliceStable(report.Registries, func(i, j int) bool {
		return strings.ToLower(report.Registries[i].Registry) < strings.ToLower(report.Registries[j].Registry)
	})
	if len(report.Packages) > 0 {
		result.URL = report.Packages[0].URL
	}
	if len(report.ObservedErrors) == len(report.Registries) && len(report.ObservedErrors) > 0 {
		result.Error = "registros de pacotes indisponíveis"
	}
	result.Data = report
	return result
}

func (c *PackageIntelligenceCollector) collectCrates(ctx context.Context, username string) ([]models.PublicPackage, models.PackageRegistryStatus) {
	profileURL := strings.TrimRight(c.cratesBaseURL, "/") + "/users/" + url.PathEscape(username)
	status := models.PackageRegistryStatus{Registry: "crates.io", Status: "ok", URL: safeHTTPURL(profileURL)}
	var userResponse cratesUserResponse
	code, err := c.getJSON(ctx, strings.TrimRight(c.cratesBaseURL, "/")+"/api/v1/users/"+url.PathEscape(username), &userResponse)
	if code == http.StatusNotFound {
		status.Status = "not_found"
		return nil, status
	}
	if err != nil {
		status.Status = "error"
		status.Error = err.Error()
		return nil, status
	}
	if userResponse.User.ID <= 0 || !strings.EqualFold(userResponse.User.Login, username) {
		status.Status = "not_found"
		return nil, status
	}

	query := url.Values{}
	query.Set("user_id", fmt.Sprintf("%d", userResponse.User.ID))
	query.Set("per_page", "100")
	query.Set("page", "1")
	endpoint := strings.TrimRight(c.cratesBaseURL, "/") + "/api/v1/crates?" + query.Encode()
	var response cratesListResponse
	code, err = c.getJSON(ctx, endpoint, &response)
	if err != nil {
		status.Status = "error"
		status.Error = err.Error()
		return nil, status
	}
	if code == http.StatusNotFound {
		status.Status = "not_found"
		return nil, status
	}

	packages := make([]models.PublicPackage, 0, min(len(response.Crates), 40))
	for _, crate := range response.Crates {
		if strings.TrimSpace(crate.Name) == "" {
			continue
		}
		packages = append(packages, models.PublicPackage{
			Registry: "crates.io", Name: crate.Name, Version: crate.MaxVersion,
			Description:   strings.TrimSpace(crate.Description),
			URL:           safeHTTPURL(strings.TrimRight(c.cratesBaseURL, "/") + "/crates/" + url.PathEscape(crate.Name)),
			RepositoryURL: normalizeRepositoryURL(crate.Repository), Maintainers: []string{userResponse.User.Login},
			MatchType: "owner", FirstPublishedAt: crate.CreatedAt, PublishedAt: crate.UpdatedAt, Downloads: crate.Downloads,
		})
		if len(packages) >= 40 {
			break
		}
	}
	status.Count = len(packages)
	if status.Count == 0 {
		status.Status = "not_found"
	}
	return packages, status
}

func (c *PackageIntelligenceCollector) collectNPM(ctx context.Context, username string) ([]models.PublicPackage, models.PackageRegistryStatus) {
	profileURL := "https://www.npmjs.com/~" + url.PathEscape(username)
	status := models.PackageRegistryStatus{Registry: "npm", Status: "ok", URL: profileURL}
	endpoint := strings.TrimRight(c.npmBaseURL, "/") + "/-/v1/search?text=" + url.QueryEscape("maintainer:"+username) + "&size=20"
	var response npmSearchResponse
	code, err := c.getJSON(ctx, endpoint, &response)
	if err != nil {
		status.Status = "error"
		status.Error = err.Error()
		return nil, status
	}
	if code == http.StatusNotFound {
		status.Status = "not_found"
		return nil, status
	}

	packages := make([]models.PublicPackage, 0, len(response.Objects))
	for _, object := range response.Objects {
		if !npmMaintainerMatches(object.Package, username) || strings.TrimSpace(object.Package.Name) == "" {
			continue
		}
		maintainers := npmMaintainerNames(object.Package.Maintainers)
		packageURL := safeHTTPURL(object.Package.Links.NPM)
		if packageURL == "" {
			packageURL = safeHTTPURL("https://www.npmjs.com/package/" + object.Package.Name)
		}
		packages = append(packages, models.PublicPackage{
			Registry: "npm", Name: object.Package.Name, Version: object.Package.Version,
			Description: strings.TrimSpace(object.Package.Description), URL: packageURL,
			RepositoryURL: normalizeRepositoryURL(object.Package.Links.Repository),
			Maintainers:   maintainers, MatchType: "maintainer", PublishedAt: object.Package.Date,
		})
	}
	status.Count = len(packages)
	if status.Count == 0 {
		status.Status = "not_found"
	}
	return packages, status
}

func (c *PackageIntelligenceCollector) collectPyPI(ctx context.Context, username string) ([]models.PublicPackage, models.PackageRegistryStatus) {
	profileURL := strings.TrimRight(c.pypiBaseURL, "/") + "/user/" + url.PathEscape(username) + "/"
	status := models.PackageRegistryStatus{Registry: "PyPI", Status: "ok", URL: safeHTTPURL(profileURL)}
	body, code, err := c.getBytes(ctx, profileURL, "text/html")
	if code == http.StatusNotFound {
		status.Status = "not_found"
		return nil, status
	}
	if err != nil {
		status.Status = "error"
		status.Error = err.Error()
		return nil, status
	}

	names := parsePyPIProjectNames(body)
	if len(names) > 12 {
		names = names[:12]
	}
	packages := make([]models.PublicPackage, 0, len(names))
	for _, name := range names {
		entry, found, fetchErr := c.collectPyPIProject(ctx, name, username)
		if fetchErr != nil {
			continue
		}
		if found {
			packages = append(packages, entry)
		}
	}
	status.Count = len(packages)
	if status.Count == 0 {
		status.Status = "not_found"
	}
	return packages, status
}

func (c *PackageIntelligenceCollector) collectPyPIProject(ctx context.Context, name, username string) (models.PublicPackage, bool, error) {
	endpoint := strings.TrimRight(c.pypiBaseURL, "/") + "/pypi/" + url.PathEscape(name) + "/json"
	var response pypiProjectResponse
	code, err := c.getJSON(ctx, endpoint, &response)
	if err != nil || code == http.StatusNotFound {
		return models.PublicPackage{}, false, err
	}
	maintainers := make([]string, 0, len(response.Roles))
	matched := false
	for _, role := range response.Roles {
		if role.User == "" {
			continue
		}
		maintainers = append(maintainers, role.User)
		if strings.EqualFold(role.User, username) {
			matched = true
		}
	}
	// A página pública do usuário é a fonte de descoberta. Quando o JSON traz
	// papéis, exigimos a correspondência exata para evitar homônimos.
	if len(response.Roles) > 0 && !matched {
		return models.PublicPackage{}, false, nil
	}
	first, latest := pypiReleaseRange(response.Releases)
	packageURL := safeHTTPURL(response.Info.PackageURL)
	if packageURL == "" {
		packageURL = safeHTTPURL(strings.TrimRight(c.pypiBaseURL, "/") + "/project/" + response.Info.Name + "/")
	}
	return models.PublicPackage{
		Registry: "PyPI", Name: firstNonBlank(response.Info.Name, name), Version: response.Info.Version,
		Description: strings.TrimSpace(response.Info.Summary), URL: packageURL,
		RepositoryURL: pypiRepositoryURL(response.Info.ProjectURLs), Maintainers: uniquePackageStrings(maintainers),
		MatchType: "owner_or_maintainer", FirstPublishedAt: first, PublishedAt: latest,
	}, true, nil
}

func (c *PackageIntelligenceCollector) getJSON(ctx context.Context, endpoint string, destination any) (int, error) {
	body, status, err := c.getBytes(ctx, endpoint, "application/json")
	if err != nil || status == http.StatusNotFound {
		return status, err
	}
	if err := json.Unmarshal(body, destination); err != nil {
		return status, fmt.Errorf("resposta inválida")
	}
	return status, nil
}

func (c *PackageIntelligenceCollector) getBytes(ctx context.Context, endpoint, accept string) ([]byte, int, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, 0, err
	}
	req.Header.Set("Accept", accept)
	req.Header.Set("User-Agent", "Heisenberg-Data/1.0 (public OSINT research; github.com/ovrride404/Heisenberg-Data)")
	resp, err := c.client.Do(req)
	if err != nil {
		return nil, 0, fmt.Errorf("fonte indisponível")
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotFound {
		return nil, resp.StatusCode, nil
	}
	if resp.StatusCode != http.StatusOK {
		return nil, resp.StatusCode, fmt.Errorf("status %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, packageResponseLimit+1))
	if err != nil {
		return nil, resp.StatusCode, fmt.Errorf("falha ao ler resposta")
	}
	if len(body) > packageResponseLimit {
		return nil, resp.StatusCode, fmt.Errorf("resposta excede o limite")
	}
	return body, resp.StatusCode, nil
}

func parsePyPIProjectNames(body []byte) []string {
	seen := make(map[string]struct{})
	var names []string
	for _, snippet := range pypiSnippetPattern.FindAll(body, 100) {
		match := hrefPattern.FindSubmatch(snippet)
		if len(match) != 2 {
			continue
		}
		parsed, err := url.Parse(html.UnescapeString(string(match[1])))
		if err != nil || parsed.Host != "" {
			continue
		}
		pathMatch := pypiProjectPathPattern.FindStringSubmatch(parsed.Path)
		if len(pathMatch) != 2 {
			continue
		}
		name, err := url.PathUnescape(pathMatch[1])
		if err != nil || name == "" {
			continue
		}
		key := strings.ToLower(name)
		if _, exists := seen[key]; exists {
			continue
		}
		seen[key] = struct{}{}
		names = append(names, name)
	}
	return names
}

func npmMaintainerMatches(pkg npmPackage, username string) bool {
	if strings.EqualFold(pkg.Publisher.Username, username) {
		return true
	}
	for _, maintainer := range pkg.Maintainers {
		if strings.EqualFold(maintainer.Username, username) {
			return true
		}
	}
	return false
}

func npmMaintainerNames(values []npmPerson) []string {
	names := make([]string, 0, len(values))
	for _, value := range values {
		if value.Username != "" {
			names = append(names, value.Username)
		} else if value.Name != "" {
			names = append(names, value.Name)
		}
	}
	return uniquePackageStrings(names)
}

func pypiReleaseRange(releases map[string][]pypiReleaseFile) (string, string) {
	var dates []string
	for _, files := range releases {
		for _, file := range files {
			if _, err := time.Parse(time.RFC3339Nano, file.UploadTime); err == nil {
				dates = append(dates, file.UploadTime)
			}
		}
	}
	sort.Strings(dates)
	if len(dates) == 0 {
		return "", ""
	}
	return dates[0], dates[len(dates)-1]
}

func pypiRepositoryURL(values map[string]string) string {
	for _, key := range []string{"Source", "Source Code", "Repository", "Code", "Homepage"} {
		if safe := normalizeRepositoryURL(values[key]); safe != "" {
			return safe
		}
	}
	return ""
}

func normalizeRepositoryURL(value string) string {
	value = strings.TrimSpace(value)
	value = strings.TrimPrefix(value, "git+")
	value = strings.TrimPrefix(value, "git://")
	if strings.HasPrefix(value, "github.com/") || strings.HasPrefix(value, "gitlab.com/") {
		value = "https://" + value
	}
	value = strings.TrimSuffix(value, ".git")
	return safeHTTPURL(value)
}

func uniquePackageStrings(values []string) []string {
	seen := make(map[string]struct{})
	result := make([]string, 0, len(values))
	for _, value := range values {
		value = strings.TrimSpace(value)
		key := strings.ToLower(value)
		if value == "" {
			continue
		}
		if _, exists := seen[key]; exists {
			continue
		}
		seen[key] = struct{}{}
		result = append(result, value)
	}
	return result
}

func firstNonBlank(values ...string) string {
	for _, value := range values {
		if strings.TrimSpace(value) != "" {
			return strings.TrimSpace(value)
		}
	}
	return ""
}

type npmSearchResponse struct {
	Objects []struct {
		Package npmPackage `json:"package"`
	} `json:"objects"`
}

type npmPackage struct {
	Name        string      `json:"name"`
	Version     string      `json:"version"`
	Description string      `json:"description"`
	Date        string      `json:"date"`
	Publisher   npmPerson   `json:"publisher"`
	Maintainers []npmPerson `json:"maintainers"`
	Links       struct {
		NPM        string `json:"npm"`
		Repository string `json:"repository"`
	} `json:"links"`
}

type npmPerson struct {
	Username string `json:"username"`
	Name     string `json:"name"`
}

type pypiProjectResponse struct {
	Info struct {
		Name        string            `json:"name"`
		Version     string            `json:"version"`
		Summary     string            `json:"summary"`
		PackageURL  string            `json:"package_url"`
		ProjectURLs map[string]string `json:"project_urls"`
	} `json:"info"`
	Roles []struct {
		Role string `json:"role"`
		User string `json:"user"`
	} `json:"roles"`
	Releases map[string][]pypiReleaseFile `json:"releases"`
}

type pypiReleaseFile struct {
	UploadTime string `json:"upload_time_iso_8601"`
}

type cratesUserResponse struct {
	User struct {
		ID    int64  `json:"id"`
		Login string `json:"login"`
	} `json:"user"`
}

type cratesListResponse struct {
	Crates []struct {
		Name        string `json:"name"`
		MaxVersion  string `json:"max_version"`
		Description string `json:"description"`
		Repository  string `json:"repository"`
		CreatedAt   string `json:"created_at"`
		UpdatedAt   string `json:"updated_at"`
		Downloads   int64  `json:"downloads"`
	} `json:"crates"`
}
