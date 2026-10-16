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
	"sort"
	"strings"
	"sync"
	"time"
	"unicode"

	"github.com/ovrride404/osint-orchestrator/internal/models"
)

const maxPersonResponseBytes = 2 << 20

type cachedPersonResult struct {
	result  models.ModuleResult
	expires time.Time
}

type personResultCache struct {
	mu      sync.Mutex
	entries map[string]cachedPersonResult
}

func newPersonResultCache() personResultCache {
	return personResultCache{entries: make(map[string]cachedPersonResult)}
}

func (c *personResultCache) get(key string) (models.ModuleResult, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	entry, ok := c.entries[key]
	if !ok || time.Now().After(entry.expires) {
		delete(c.entries, key)
		return models.ModuleResult{}, false
	}
	return entry.result, true
}

func (c *personResultCache) put(key string, result models.ModuleResult) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.entries) >= 250 {
		for k, entry := range c.entries {
			if time.Now().After(entry.expires) {
				delete(c.entries, k)
			}
		}
	}
	c.entries[key] = cachedPersonResult{result: result, expires: time.Now().Add(20 * time.Minute)}
}

type requestPacer struct {
	mu          sync.Mutex
	nextRequest time.Time
	interval    time.Duration
}

func (p *requestPacer) wait(ctx context.Context) error {
	p.mu.Lock()
	wait := time.Until(p.nextRequest)
	if wait < 0 {
		wait = 0
	}
	p.nextRequest = time.Now().Add(wait + p.interval)
	p.mu.Unlock()
	if wait == 0 {
		return nil
	}
	timer := time.NewTimer(wait)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

// GitHubPersonCollector usa a busca oficial de usuários e enriquece somente
// os três melhores resultados. Isso mantém a investigação dentro de um
// orçamento previsível de requisições.
type GitHubPersonCollector struct {
	client *http.Client
	token  string
	cache  personResultCache
	pacer  requestPacer
}

func NewGitHubPersonCollector(token string) *GitHubPersonCollector {
	return &GitHubPersonCollector{
		client: &http.Client{Timeout: 15 * time.Second},
		token:  strings.TrimSpace(token),
		cache:  newPersonResultCache(),
		pacer:  requestPacer{interval: 1100 * time.Millisecond},
	}
}

func (c *GitHubPersonCollector) Name() string                      { return "github_people" }
func (c *GitHubPersonCollector) Supports(t models.TargetType) bool { return t == models.TargetPerson }

type githubUserSearch struct {
	Items []struct {
		Login   string `json:"login"`
		HTMLURL string `json:"html_url"`
	} `json:"items"`
}

type githubUser struct {
	Login    string `json:"login"`
	Name     string `json:"name"`
	HTMLURL  string `json:"html_url"`
	Company  string `json:"company"`
	Location string `json:"location"`
	Bio      string `json:"bio"`
	Blog     string `json:"blog"`
}

func (c *GitHubPersonCollector) Collect(ctx context.Context, target models.Target) models.ModuleResult {
	result := models.ModuleResult{Source: c.Name(), FetchedAt: time.Now()}
	if target.Person == nil {
		result.Data = []models.Evidence{}
		return result
	}
	cacheKey := personCacheKey(target)
	if cached, ok := c.cache.get(cacheKey); ok {
		cached.FetchedAt = time.Now()
		return cached
	}

	query := quoteSearchPhrase(target.Person.FullName)
	if target.Person.City != "" {
		query += " location:" + quoteSearchPhrase(target.Person.City)
	}
	endpoint := "https://api.github.com/search/users?q=" + url.QueryEscape(query) + "&per_page=5"
	result.URL = endpoint

	var search githubUserSearch
	if err := c.getJSON(ctx, endpoint, &search); err != nil {
		result.Error = err.Error()
		return result
	}

	evidence := make([]models.Evidence, 0, 3)
	for i, item := range search.Items {
		if i >= 3 {
			break
		}
		var profile githubUser
		if err := c.getJSON(ctx, "https://api.github.com/users/"+url.PathEscape(item.Login), &profile); err != nil {
			continue
		}
		signals := map[string]string{"username": profile.Login}
		if profile.Location != "" {
			signals["city"] = profile.Location
		}
		if profile.Company != "" {
			signals["organization"] = strings.TrimPrefix(profile.Company, "@")
		}
		if profile.Blog != "" {
			signals["domain"] = profile.Blog
		}
		displayName := profile.Name
		if displayName == "" {
			displayName = profile.Login
		}
		evidence = append(evidence, models.Evidence{
			Source: c.Name(), URL: profile.HTMLURL, Title: displayName + " (@" + profile.Login + ")",
			Snippet: profile.Bio, MatchedName: displayName, Signals: signals,
			Reliability: 0.90, ObservedAt: time.Now(),
		})
	}
	result.Data = evidence
	c.cache.put(cacheKey, result)
	return result
}

func (c *GitHubPersonCollector) getJSON(ctx context.Context, endpoint string, dst any) error {
	if err := c.pacer.wait(ctx); err != nil {
		return err
	}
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
		return fmt.Errorf("GitHub indisponível: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusForbidden || resp.StatusCode == http.StatusTooManyRequests {
		return fmt.Errorf("limite de requisições do GitHub atingido")
	}
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("GitHub retornou status %d", resp.StatusCode)
	}
	return json.NewDecoder(io.LimitReader(resp.Body, maxPersonResponseBytes)).Decode(dst)
}

func buildPersonQueries(person models.PersonTarget) []string {
	variants := GenerateNameVariants(person.FullName)
	queries := make([]string, 0, 3)
	for _, variant := range variants {
		if len(queries) >= 3 {
			break
		}
		query := quoteSearchPhrase(variant)
		if person.City != "" {
			query += " " + quoteSearchPhrase(person.City)
		}
		if person.State != "" {
			query += " " + quoteSearchPhrase(person.State)
		}
		if person.Country != "" {
			query += " " + quoteSearchPhrase(person.Country)
		}
		if person.Organization != "" {
			query += " " + quoteSearchPhrase(person.Organization)
		}
		queries = append(queries, query)
	}
	return queries
}

func quoteSearchPhrase(value string) string {
	value = strings.ReplaceAll(value, "\"", " ")
	value = strings.Join(strings.Fields(value), " ")
	return "\"" + value + "\""
}

func inferWebSignals(rawURL string, person models.PersonTarget) map[string]string {
	signals := make(map[string]string)
	parsed, err := url.Parse(rawURL)
	if err == nil {
		host := strings.TrimPrefix(strings.ToLower(parsed.Hostname()), "www.")
		for _, domain := range person.Domains {
			if host == strings.TrimPrefix(strings.ToLower(domain), "www.") {
				signals["domain"] = host
			}
		}
		parts := strings.FieldsFunc(strings.Trim(parsed.Path, "/"), func(r rune) bool { return r == '/' })
		if len(parts) > 0 {
			candidate := strings.TrimPrefix(parts[len(parts)-1], "@")
			for _, username := range person.Usernames {
				if normalizeText(candidate) == normalizeText(strings.TrimPrefix(username, "@")) {
					signals["username"] = candidate
				}
			}
		}
	}
	return signals
}

func personCacheKey(target models.Target) string {
	b, _ := json.Marshal(target.Person)
	return normalizeText(target.Value) + ":" + string(b)
}

var accentReplacer = strings.NewReplacer(
	"á", "a", "à", "a", "â", "a", "ã", "a", "ä", "a",
	"é", "e", "è", "e", "ê", "e", "ë", "e",
	"í", "i", "ì", "i", "î", "i", "ï", "i",
	"ó", "o", "ò", "o", "ô", "o", "õ", "o", "ö", "o",
	"ú", "u", "ù", "u", "û", "u", "ü", "u", "ç", "c", "ñ", "n",
)

func normalizeText(value string) string {
	value = accentReplacer.Replace(strings.ToLower(strings.TrimSpace(value)))
	var b strings.Builder
	lastSpace := false
	for _, r := range value {
		if unicode.IsLetter(r) || unicode.IsDigit(r) {
			b.WriteRune(r)
			lastSpace = false
		} else if !lastSpace {
			b.WriteByte(' ')
			lastSpace = true
		}
	}
	return strings.TrimSpace(b.String())
}

func GenerateNameVariants(fullName string) []string {
	original := strings.TrimSpace(fullName)
	normalized := normalizeText(original)
	tokens := strings.Fields(normalized)
	particles := map[string]bool{"da": true, "das": true, "de": true, "do": true, "dos": true, "e": true}
	withoutParticles := make([]string, 0, len(tokens))
	for _, token := range tokens {
		if !particles[token] {
			withoutParticles = append(withoutParticles, token)
		}
	}
	candidates := []string{original, normalized, strings.Join(withoutParticles, " ")}
	if len(withoutParticles) >= 2 {
		candidates = append(candidates, withoutParticles[0]+" "+withoutParticles[len(withoutParticles)-1])
		var initials strings.Builder
		for _, token := range withoutParticles[:len(withoutParticles)-1] {
			initials.WriteByte(token[0])
			initials.WriteByte(' ')
		}
		candidates = append(candidates, strings.TrimSpace(initials.String())+" "+withoutParticles[len(withoutParticles)-1])
	}
	seen := make(map[string]bool)
	variants := make([]string, 0, 5)
	for _, candidate := range candidates {
		key := normalizeText(candidate)
		if key == "" || seen[key] {
			continue
		}
		seen[key] = true
		variants = append(variants, candidate)
		if len(variants) == 5 {
			break
		}
	}
	return variants
}

func deduplicateEvidence(input []models.Evidence) []models.Evidence {
	seen := make(map[string]bool)
	out := make([]models.Evidence, 0, len(input))
	for _, evidence := range input {
		if evidence.State == "" {
			evidence.State = models.EvidenceObserved
		}
		canonical := canonicalEvidenceURL(evidence.URL)
		key := evidence.Source + ":" + canonical
		if canonical == "" {
			key = evidence.Source + ":" + normalizeText(evidence.Title)
		}
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, evidence)
	}
	return out
}

func canonicalEvidenceURL(raw string) string {
	parsed, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || (parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.Host == "" {
		return ""
	}
	parsed.Fragment = ""
	parsed.RawQuery = ""
	parsed.Host = strings.ToLower(parsed.Host)
	parsed.Path = strings.TrimSuffix(parsed.Path, "/")
	return parsed.String()
}

func ResolvePeople(target models.PersonTarget, evidence []models.Evidence) []models.PersonCandidate {
	candidates := make([]models.PersonCandidate, 0, len(evidence))
	for _, item := range deduplicateEvidence(evidence) {
		merged := false
		for i := range candidates {
			if shouldMergeEvidence(candidates[i].Evidence[0], item) {
				candidates[i].Evidence = append(candidates[i].Evidence, item)
				merged = true
				break
			}
		}
		if !merged {
			name := item.MatchedName
			if name == "" {
				name = item.Title
			}
			hash := sha256.Sum256([]byte(canonicalEvidenceURL(item.URL)))
			candidates = append(candidates, models.PersonCandidate{ID: hex.EncodeToString(hash[:6]), DisplayName: name, Evidence: []models.Evidence{item}})
		}
	}
	for i := range candidates {
		scoreCandidate(target, &candidates[i])
	}
	sort.SliceStable(candidates, func(i, j int) bool { return candidates[i].Score > candidates[j].Score })
	return candidates
}

func shouldMergeEvidence(a, b models.Evidence) bool {
	if canonicalEvidenceURL(a.URL) == canonicalEvidenceURL(b.URL) {
		return true
	}
	if a.Signals["username"] != "" && normalizeText(a.Signals["username"]) == normalizeText(b.Signals["username"]) {
		return true
	}
	nameClose := nameSimilarity(a.MatchedName, b.MatchedName) >= 0.92
	sameCity := signalMatches(a.Signals["city"], b.Signals["city"])
	sameOrg := signalMatches(a.Signals["organization"], b.Signals["organization"])
	return nameClose && (sameCity || sameOrg)
}

func scoreCandidate(target models.PersonTarget, candidate *models.PersonCandidate) {
	breakdown := map[string]float64{}
	contradictions := make([]string, 0)
	bestName := 0.0
	sources := make(map[string]bool)
	for index := range candidate.Evidence {
		item := &candidate.Evidence[index]
		sources[item.Source] = true
		if item.State == "" {
			item.State = models.EvidenceObserved
		}
		if similarity := nameSimilarity(target.FullName, item.MatchedName); similarity > bestName {
			bestName = similarity
		}
		breakdown["confiabilidade_fontes"] += 10 * item.Reliability
		if signalContains(target.City, item.Signals["city"]) {
			breakdown["cidade"] = 20
		}
		if signalContains(target.Organization, item.Signals["organization"]) {
			breakdown["organizacao"] = 25
		}
		for _, username := range target.Usernames {
			if signalMatches(username, item.Signals["username"]) {
				breakdown["username"] = 30
				item.State = models.EvidenceVerified
			}
		}
		for _, domain := range target.Domains {
			if signalContains(domain, item.Signals["domain"]) {
				breakdown["dominio"] = 25
			}
		}
		for _, knownURL := range target.KnownURLs {
			if canonicalEvidenceURL(knownURL) == canonicalEvidenceURL(item.URL) {
				breakdown["url_conhecida"] = 30
				item.State = models.EvidenceVerified
			}
		}
		if target.City != "" && item.Signals["city"] != "" && !signalContains(target.City, item.Signals["city"]) {
			breakdown["contradicoes"] -= 30
			contradictions = append(contradictions, "cidade divergente: "+item.Signals["city"])
			item.State = models.EvidenceContradicted
		}
	}
	breakdown["similaridade_nome"] = 30 * bestName
	if len(sources) > 1 {
		breakdown["corroboracao"] = minFloat(20, float64(len(sources)-1)*10)
		for index := range candidate.Evidence {
			if candidate.Evidence[index].State != models.EvidenceContradicted {
				candidate.Evidence[index].State = models.EvidenceCorroborated
			}
		}
	}
	total := 0.0
	for _, value := range breakdown {
		total += value
	}
	if total < 0 {
		total = 0
	}
	if total > 100 {
		total = 100
	}
	candidate.Score = float64(int(total+0.5)) / 100
	candidate.ScoreBreakdown = breakdown
	candidate.Contradictions = uniqueStrings(contradictions)
}

func nameSimilarity(a, b string) float64 {
	if signalContains(a, b) {
		return 1
	}
	aTokens, bTokens := strings.Fields(normalizeText(a)), strings.Fields(normalizeText(b))
	if len(aTokens) == 0 || len(bTokens) == 0 {
		return 0
	}
	aSet, bSet := make(map[string]bool), make(map[string]bool)
	for _, token := range aTokens {
		aSet[token] = true
	}
	for _, token := range bTokens {
		bSet[token] = true
	}
	intersection := 0
	for token := range aSet {
		if bSet[token] {
			intersection++
		}
	}
	union := len(aSet) + len(bSet) - intersection
	return float64(intersection) / float64(union)
}

func signalMatches(a, b string) bool {
	return a != "" && b != "" && normalizeText(a) == normalizeText(b)
}
func signalContains(a, b string) bool {
	na, nb := normalizeText(a), normalizeText(b)
	return na != "" && nb != "" && (strings.Contains(na, nb) || strings.Contains(nb, na))
}
func minFloat(a, b float64) float64 {
	if a < b {
		return a
	}
	return b
}
func uniqueStrings(values []string) []string {
	seen := make(map[string]bool)
	out := make([]string, 0, len(values))
	for _, value := range values {
		if !seen[value] {
			seen[value] = true
			out = append(out, value)
		}
	}
	return out
}
