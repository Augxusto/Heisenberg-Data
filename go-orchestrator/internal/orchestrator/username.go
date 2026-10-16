package orchestrator

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/ovrride404/osint-orchestrator/internal/models"
	"github.com/ovrride404/osint-orchestrator/internal/scraper"
)

// UsernameCollector verifica se um username existe em várias plataformas
// públicas (estilo Sherlock). Cada plataforma tem sua própria regra de
// "existe" porque cada site sinaliza usuário-não-encontrado de um jeito
// diferente (status HTTP na maioria, mas ex: Hacker News sempre devolve
// 200 e você precisa checar o texto da página).
//
// Fontes simples são consultadas diretamente em Go. Plataformas com mais
// proteção são roteadas pelo serviço HTTP Python.
type UsernameCollector struct {
	httpClient    *http.Client
	scraperClient *scraper.Client
}

// O argumento é opcional para manter o collector fácil de testar e reutilizar.
// Quando presente, ele habilita as fontes que precisam de browser/anti-bot.
func NewUsernameCollector(scraperClients ...*scraper.Client) *UsernameCollector {
	collector := &UsernameCollector{
		httpClient: &http.Client{Timeout: 12 * time.Second},
	}
	if len(scraperClients) > 0 {
		collector.scraperClient = scraperClients[0]
	}
	return collector
}

func (u *UsernameCollector) Name() string {
	return "username_recon"
}

func (u *UsernameCollector) Supports(targetType models.TargetType) bool {
	return targetType == models.TargetUsername || targetType == models.TargetIdentifier
}

func (u *UsernameCollector) HealthSources() []sourceDefinition {
	sources := make([]sourceDefinition, 0, len(usernamePlatforms))
	for _, platform := range usernamePlatforms {
		sources = append(sources, sourceDefinition{
			ID: usernameSourceID(platform.name), Label: platform.name,
			Group:       platform.category,
			TargetTypes: []models.TargetType{models.TargetUsername, models.TargetIdentifier},
		})
	}
	return sources
}

type platformCheck struct {
	name        string
	category    string
	urlTemplate string
	mode        scraper.FetchMode
	notFound    []string
}

const bodyPeekBytes = 64 * 1024

var (
	titlePattern   = regexp.MustCompile(`(?is)<title\b[^>]*>(.*?)</title>`)
	headingPattern = regexp.MustCompile(`(?is)<h1\b[^>]*>(.*?)</h1>`)
	metaPattern    = regexp.MustCompile(`(?is)<meta\b[^>]*>`)
	linkPattern    = regexp.MustCompile(`(?is)<link\b[^>]*>`)
	tagPattern     = regexp.MustCompile(`(?is)<[^>]+>`)
)

var usernamePlatforms = []platformCheck{
	{name: "GitHub", category: "desenvolvimento", urlTemplate: "https://github.com/%s"},
	{name: "GitLab", category: "desenvolvimento", urlTemplate: "https://gitlab.com/%s"},
	{name: "Reddit", category: "social", urlTemplate: "https://www.reddit.com/user/%s", notFound: []string{"page not found", "nobody on reddit goes by that name"}},
	{name: "Dev.to", category: "desenvolvimento", urlTemplate: "https://dev.to/%s", notFound: []string{"page not found"}},
	{name: "Keybase", category: "identidade", urlTemplate: "https://keybase.io/%s"},
	{
		// Hacker News não usa 404 -- sempre devolve 200 e mostra
		// "No such user." no corpo quando o usuário não existe.
		name:        "HackerNews",
		category:    "comunidade",
		urlTemplate: "https://news.ycombinator.com/user?id=%s",
		notFound:    []string{"no such user"},
	},
	{name: "Codeberg", category: "desenvolvimento", urlTemplate: "https://codeberg.org/%s"},
	{name: "Bitbucket", category: "desenvolvimento", urlTemplate: "https://bitbucket.org/%s/"},
	{name: "Docker Hub", category: "desenvolvimento", urlTemplate: "https://hub.docker.com/u/%s"},
	{name: "npm", category: "desenvolvimento", urlTemplate: "https://www.npmjs.com/~%s"},
	{name: "PyPI", category: "desenvolvimento", urlTemplate: "https://pypi.org/user/%s/"},
	{name: "Replit", category: "desenvolvimento", urlTemplate: "https://replit.com/@%s", notFound: []string{"user not found"}},

	// Redes sociais, mensageria e publicação.
	{name: "LinkedIn", category: "profissional", urlTemplate: "https://www.linkedin.com/in/%s", mode: scraper.ModeStealthy, notFound: []string{"page not found", "profile not found", "this page doesn’t exist", "this page doesn't exist"}},
	{name: "Instagram", category: "social", urlTemplate: "https://www.instagram.com/%s/", mode: scraper.ModeStealthy, notFound: []string{"sorry, this page isn't available", "page not found"}},
	{name: "TikTok", category: "social", urlTemplate: "https://www.tiktok.com/@%s", mode: scraper.ModeStealthy, notFound: []string{"couldn't find this account", "couldn’t find this account"}},
	{name: "X", category: "social", urlTemplate: "https://x.com/%s", mode: scraper.ModeDynamic, notFound: []string{"this account doesn’t exist", "this account doesn't exist"}},
	{name: "Facebook", category: "social", urlTemplate: "https://www.facebook.com/%s", mode: scraper.ModeStealthy, notFound: []string{"this content isn't available", "page isn't available"}},
	{name: "Threads", category: "social", urlTemplate: "https://www.threads.net/@%s", mode: scraper.ModeStealthy, notFound: []string{"page not found", "content isn't available"}},
	{name: "YouTube", category: "vídeo", urlTemplate: "https://www.youtube.com/@%s", mode: scraper.ModeStealthy, notFound: []string{"404 not found", "this page isn't available"}},
	{name: "Snapchat", category: "social", urlTemplate: "https://www.snapchat.com/add/%s", mode: scraper.ModeStealthy, notFound: []string{"content not found", "couldn't find"}},
	{name: "Tumblr", category: "social", urlTemplate: "https://%s.tumblr.com", notFound: []string{"there's nothing here", "not found"}},
	{name: "Flickr", category: "portfólio", urlTemplate: "https://www.flickr.com/people/%s/", notFound: []string{"page not found"}},
	{name: "Telegram", category: "social", urlTemplate: "https://t.me/%s", notFound: []string{"username not found"}},
	{name: "VK", category: "social", urlTemplate: "https://vk.com/%s", notFound: []string{"page has been removed", "page not found"}},
	{name: "Quora", category: "comunidade", urlTemplate: "https://www.quora.com/profile/%s", mode: scraper.ModeStealthy, notFound: []string{"page not found"}},
	{name: "Medium", category: "publicação", urlTemplate: "https://medium.com/@%s", notFound: []string{"page not found", "out of nothing, something"}},
	{name: "Wattpad", category: "publicação", urlTemplate: "https://www.wattpad.com/user/%s", notFound: []string{"user not found"}},
	{name: "Twitch", category: "social", urlTemplate: "https://www.twitch.tv/%s", notFound: []string{"unless you've got a time machine", "content is unavailable"}},
	{name: "Pinterest", category: "social", urlTemplate: "https://www.pinterest.com/%s/", notFound: []string{"couldn't find that page"}},

	// Comunidades técnicas e profissionais.
	{name: "Kaggle", category: "dados", urlTemplate: "https://www.kaggle.com/%s", notFound: []string{"page not found"}},
	{name: "Hugging Face", category: "dados", urlTemplate: "https://huggingface.co/%s", notFound: []string{"page not found"}},
	{name: "LeetCode", category: "desenvolvimento", urlTemplate: "https://leetcode.com/u/%s/", notFound: []string{"user not found", "page not found"}},
	{name: "SourceForge", category: "desenvolvimento", urlTemplate: "https://sourceforge.net/u/%s/profile/", notFound: []string{"user not found"}},
	{name: "Launchpad", category: "desenvolvimento", urlTemplate: "https://launchpad.net/~%s", notFound: []string{"page not found"}},
	{name: "Gitee", category: "desenvolvimento", urlTemplate: "https://gitee.com/%s", notFound: []string{"page not found"}},
	{name: "CodePen", category: "desenvolvimento", urlTemplate: "https://codepen.io/%s", notFound: []string{"page not found"}},
	{name: "Hashnode", category: "publicação", urlTemplate: "https://hashnode.com/@%s", notFound: []string{"page not found"}},
	{name: "Product Hunt", category: "profissional", urlTemplate: "https://www.producthunt.com/@%s", notFound: []string{"page not found"}},
	{name: "HackerOne", category: "segurança", urlTemplate: "https://hackerone.com/%s", notFound: []string{"page not found"}},
	{name: "Freelancer", category: "profissional", urlTemplate: "https://www.freelancer.com/u/%s", notFound: []string{"profile not found"}},
	{name: "Fiverr", category: "profissional", urlTemplate: "https://www.fiverr.com/%s", notFound: []string{"page not found"}},
	{name: "TradingView", category: "finanças", urlTemplate: "https://www.tradingview.com/u/%s/", notFound: []string{"page not found"}},

	// Portfólios, música, cinema e páginas pessoais.
	{name: "Unsplash", category: "portfólio", urlTemplate: "https://unsplash.com/@%s", notFound: []string{"page not found"}},
	{name: "Behance", category: "portfólio", urlTemplate: "https://www.behance.net/%s", notFound: []string{"page not found"}},
	{name: "Dribbble", category: "portfólio", urlTemplate: "https://dribbble.com/%s", notFound: []string{"page not found"}},
	{name: "DeviantArt", category: "portfólio", urlTemplate: "https://www.deviantart.com/%s", notFound: []string{"deviantart - 404"}},
	{name: "ArtStation", category: "portfólio", urlTemplate: "https://www.artstation.com/%s", notFound: []string{"page not found"}},
	{name: "500px", category: "portfólio", urlTemplate: "https://500px.com/p/%s", notFound: []string{"page not found"}},
	{name: "SoundCloud", category: "música", urlTemplate: "https://soundcloud.com/%s", notFound: []string{"we can’t find that user", "we can't find that user"}},
	{name: "Bandcamp", category: "música", urlTemplate: "https://%s.bandcamp.com", notFound: []string{"sorry, that something isn’t here", "not found"}},
	{name: "Mixcloud", category: "música", urlTemplate: "https://www.mixcloud.com/%s/", notFound: []string{"page not found"}},
	{name: "Last.fm", category: "música", urlTemplate: "https://www.last.fm/user/%s", notFound: []string{"user not found"}},
	{name: "Vimeo", category: "vídeo", urlTemplate: "https://vimeo.com/%s", notFound: []string{"we couldn't find that page"}},
	{name: "Letterboxd", category: "cinema", urlTemplate: "https://letterboxd.com/%s/", notFound: []string{"page not found"}},
	{name: "About.me", category: "página pessoal", urlTemplate: "https://about.me/%s", notFound: []string{"page not found"}},
	{name: "Linktree", category: "página pessoal", urlTemplate: "https://linktr.ee/%s", notFound: []string{"page not found", "this linktree could not be found"}},
	{name: "Patreon", category: "criadores", urlTemplate: "https://www.patreon.com/%s", notFound: []string{"page not found", "couldn't find"}},
	{name: "Ko-fi", category: "criadores", urlTemplate: "https://ko-fi.com/%s", notFound: []string{"page not found"}},
	{name: "Buy Me a Coffee", category: "criadores", urlTemplate: "https://buymeacoffee.com/%s", notFound: []string{"page not found"}},

	// Jogos e comunidades competitivas.
	{name: "Steam", category: "jogos", urlTemplate: "https://steamcommunity.com/id/%s", notFound: []string{"the specified profile could not be found"}},
	{name: "Chess.com", category: "jogos", urlTemplate: "https://www.chess.com/member/%s", notFound: []string{"page not found", "member not found"}},
	{name: "Lichess", category: "jogos", urlTemplate: "https://lichess.org/@/%s", notFound: []string{"page not found"}},
	{name: "Speedrun.com", category: "jogos", urlTemplate: "https://www.speedrun.com/users/%s", notFound: []string{"user not found", "page not found"}},
}

func (u *UsernameCollector) Collect(ctx context.Context, target models.Target) models.ModuleResult {
	return u.collect(ctx, target, nil)
}

// CollectWithProgress publica o resultado de cada plataforma assim que ela
// termina, enquanto preserva o resultado agregado usado no relatório final.
func (u *UsernameCollector) CollectWithProgress(
	ctx context.Context,
	target models.Target,
	onProgress func(models.UsernameProfile, int),
) models.ModuleResult {
	return u.collect(ctx, target, onProgress)
}

func (u *UsernameCollector) collect(
	ctx context.Context,
	target models.Target,
	onProgress func(models.UsernameProfile, int),
) models.ModuleResult {
	result := models.ModuleResult{
		Source:    u.Name(),
		FetchedAt: time.Now(),
	}

	username := extractUsername(target.Value)
	if username == "" {
		result.Data = []models.UsernameProfile{}
		return result
	}

	var wg sync.WaitGroup
	results := make(chan models.UsernameProfile, len(usernamePlatforms))
	// Evita rajadas e limita browsers pesados separadamente para controlar
	// o consumo de memória do serviço de scraping.
	directSemaphore := make(chan struct{}, 8)
	scraperSemaphore := make(chan struct{}, 2)

	for _, platform := range usernamePlatforms {
		wg.Add(1)
		go func(p platformCheck) {
			defer wg.Done()
			semaphore := directSemaphore
			if p.mode != "" {
				semaphore = scraperSemaphore
			}
			semaphore <- struct{}{}
			defer func() { <-semaphore }()

			profileURL := fmt.Sprintf(p.urlTemplate, url.PathEscape(username))
			profile := u.checkProfile(ctx, username, profileURL, p)
			results <- profile
			if onProgress != nil {
				onProgress(profile, len(usernamePlatforms))
			}
		}(platform)
	}

	wg.Wait()
	close(results)

	profiles := make([]models.UsernameProfile, 0, len(usernamePlatforms))
	for profile := range results {
		profiles = append(profiles, profile)
	}
	sort.Slice(profiles, func(i, j int) bool { return profiles[i].Platform < profiles[j].Platform })
	result.Data = profiles
	return result
}

func (u *UsernameCollector) checkProfile(ctx context.Context, username, profileURL string, p platformCheck) models.UsernameProfile {
	result := models.UsernameProfile{Platform: p.name, Category: p.category, URL: profileURL}

	var status int
	var body string
	var resolvedURL string
	var err error
	if p.mode != "" {
		if u.scraperClient == nil {
			result.Status = "error"
			result.Error = "scraper service não configurado"
			return result
		}
		var response *scraper.ScrapeResponse
		response, err = u.scraperClient.Scrape(ctx, scraper.ScrapeRequest{
			URL: profileURL, Mode: p.mode, TimeoutSeconds: 30,
		})
		if response != nil {
			status, body = response.Status, response.HTML
			resolvedURL = response.URL
		}
	} else {
		status, body, resolvedURL, err = u.fetchDirect(ctx, profileURL)
	}

	result.HTTPStatus = status
	if resolvedURL != "" && resolvedURL != profileURL {
		result.ResolvedURL = resolvedURL
	}
	if err != nil {
		result.Status = "error"
		result.Error = err.Error()
		return result
	}
	result.Status = classifyUsernameResponse(status, body, p.notFound, username, profileURL, resolvedURL)
	return result
}

func (u *UsernameCollector) fetchDirect(ctx context.Context, profileURL string) (int, string, string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, profileURL, nil)
	if err != nil {
		return 0, "", "", err
	}
	// User-Agent de browser normal -- sem isso, algumas plataformas
	// bloqueiam ou tratam a requisição de forma diferente.
	req.Header.Set("User-Agent", "Mozilla/5.0 (compatible; osint-recon/0.1)")

	resp, err := u.httpClient.Do(req)
	if err != nil {
		return 0, "", "", err
	}
	defer resp.Body.Close()

	limited := io.LimitReader(resp.Body, bodyPeekBytes)
	bodyBytes, err := io.ReadAll(limited)
	if err != nil {
		return resp.StatusCode, "", resp.Request.URL.String(), err
	}

	return resp.StatusCode, string(bodyBytes), resp.Request.URL.String(), nil
}

func classifyUsernameResponse(status int, body string, notFoundMarkers []string, username, requestedURL, resolvedURL string) string {
	if status == http.StatusNotFound || status == http.StatusGone {
		return "not_found"
	}
	if status == http.StatusUnauthorized || status == http.StatusForbidden || status == http.StatusTooManyRequests {
		return "blocked"
	}
	// O LinkedIn usa 999 como resposta anti-automação. Não é um status HTTP
	// padrão nem significa que o perfil não existe.
	if status == 999 {
		return "blocked"
	}
	if status < 200 || status >= 400 {
		return "error"
	}
	if redirectStatus := classifyUsernameRedirect(requestedURL, resolvedURL); redirectStatus != "" {
		return redirectStatus
	}

	lowerBody := strings.ToLower(body)
	for _, marker := range notFoundMarkers {
		if strings.Contains(lowerBody, strings.ToLower(marker)) {
			return "not_found"
		}
	}

	snippets := identitySnippets(body)
	if pageLooksMissing(snippets) {
		return "not_found"
	}
	if containsUsernameEvidence(snippets, username) {
		return "found"
	}
	if pageLooksBlocked(lowerBody) {
		return "blocked"
	}
	return "unconfirmed"
}

// Redirecionamentos para login, para a home ou para outro domínio não são
// confirmação de perfil. Muitos sites usam esses fluxos como um soft 404.
func classifyUsernameRedirect(requestedURL, resolvedURL string) string {
	if resolvedURL == "" || requestedURL == resolvedURL {
		return ""
	}
	requested, requestErr := url.Parse(requestedURL)
	resolved, resolvedErr := url.Parse(resolvedURL)
	if requestErr != nil || resolvedErr != nil {
		return "unconfirmed"
	}

	resolvedPath := strings.ToLower(strings.TrimSuffix(resolved.Path, "/"))
	for _, marker := range []string{"/login", "/signin", "/sign-in", "/auth", "/checkpoint", "/accounts/login"} {
		if strings.Contains(resolvedPath, marker) {
			return "blocked"
		}
	}
	if normalizedHostname(requested.Hostname()) != normalizedHostname(resolved.Hostname()) {
		return "unconfirmed"
	}
	if resolvedPath == "" && strings.Trim(requested.Path, "/") != "" {
		return "not_found"
	}
	return ""
}

func normalizedHostname(host string) string {
	return strings.TrimPrefix(strings.ToLower(host), "www.")
}

// Apenas título, H1 e metadados de identidade contam como evidência. Procurar
// no HTML inteiro daria falsos positivos porque scripts repetem a URL pedida.
func identitySnippets(body string) []string {
	var snippets []string
	for _, pattern := range []*regexp.Regexp{titlePattern, headingPattern} {
		for _, match := range pattern.FindAllStringSubmatch(body, 4) {
			if len(match) > 1 {
				snippets = append(snippets, tagPattern.ReplaceAllString(match[1], " "))
			}
		}
	}
	for _, tag := range metaPattern.FindAllString(body, 32) {
		lowerTag := strings.ToLower(tag)
		if strings.Contains(lowerTag, "og:title") ||
			strings.Contains(lowerTag, "og:url") ||
			strings.Contains(lowerTag, "twitter:title") ||
			strings.Contains(lowerTag, "profile:username") ||
			strings.Contains(lowerTag, "twitter:creator") {
			snippets = append(snippets, tag)
		}
	}
	// O LinkedIn mostra o nome real no título/H1, mas mantém o slug do perfil
	// na URL canônica. Esse é um sinal de identidade mais útil que procurar o
	// username no HTML inteiro, onde scripts podem apenas repetir a URL pedida.
	for _, tag := range linkPattern.FindAllString(body, 32) {
		lowerTag := strings.ToLower(tag)
		if strings.Contains(lowerTag, "rel") && strings.Contains(lowerTag, "canonical") {
			snippets = append(snippets, tag)
		}
	}
	return snippets
}

func pageLooksMissing(snippets []string) bool {
	joined := strings.ToLower(strings.Join(snippets, " "))
	for _, marker := range []string{"404", "not found", "doesn't exist", "does not exist", "isn't available", "is not available"} {
		if strings.Contains(joined, marker) {
			return true
		}
	}
	return false
}

func containsUsernameEvidence(snippets []string, username string) bool {
	username = strings.ToLower(strings.TrimPrefix(username, "@"))
	if username == "" {
		return false
	}
	for _, snippet := range snippets {
		if strings.Contains(strings.ToLower(snippet), username) {
			return true
		}
	}
	return false
}

func pageLooksBlocked(lowerBody string) bool {
	for _, marker := range []string{"access denied", "verify you are human", "captcha", "temporarily blocked", "too many requests"} {
		if strings.Contains(lowerBody, marker) {
			return true
		}
	}
	return false
}

// extractUsername tenta reconhecer um username válido no target. Aceita
// "@handle" (remove o @) ou um identificador simples sem espaços/pontos
// (pra não confundir com domínio tipo "exemplo.com" ou e-mail).
func extractUsername(target string) string {
	t := strings.TrimSpace(target)
	if t == "" {
		return ""
	}

	if strings.HasPrefix(t, "@") {
		t = strings.TrimPrefix(t, "@")
	} else if strings.ContainsAny(t, "@. ") || strings.Contains(t, "://") {
		// Tem @ (e-mail), ponto (domínio) ou espaço (nome) -- não é
		// claramente um username, deixa pra outro collector tratar.
		return ""
	}

	if len(t) < 2 {
		return ""
	}

	for _, r := range t {
		if !((r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') ||
			(r >= '0' && r <= '9') || r == '_' || r == '-' || r == '.') {
			return ""
		}
	}

	return strings.ToLower(t)
}
