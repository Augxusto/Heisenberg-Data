package orchestrator

import (
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/ovrride404/osint-orchestrator/internal/models"
)

func buildTimeline(job *models.Job) []models.TimelineEvent {
	if job == nil {
		return nil
	}
	events := make([]models.TimelineEvent, 0, 32)
	add := func(event models.TimelineEvent) {
		if event.At.IsZero() || strings.TrimSpace(event.Title) == "" {
			return
		}
		if event.State == "" {
			event.State = models.EvidenceObserved
		}
		event.Entity = strings.TrimSpace(event.Entity)
		event.Detail = strings.TrimSpace(event.Detail)
		event.URL = safeHTTPURL(event.URL)
		events = append(events, event)
	}

	if registration := job.DomainRDAP; registration != nil {
		entity := firstTimelineValue(registration.RegisteredDomain, registration.Domain, job.Target)
		for _, item := range registration.Events {
			kind, meaning, title := rdapTimelineLabels(item.Action)
			add(models.TimelineEvent{
				At: item.Date, Kind: kind, Meaning: meaning, EntityType: "domain", Entity: entity,
				Title: title, Detail: registration.Registrar, Source: "RDAP", URL: registration.SourceURL,
			})
		}
	}

	if history := job.DomainHistory; history != nil {
		entity := firstTimelineValue(history.Domain, job.Target)
		add(models.TimelineEvent{
			At: history.FirstSeen, Kind: "archive_first_seen", Meaning: "observed", EntityType: "domain", Entity: entity,
			Title: "Primeira observação no arquivo", Detail: timelineArchiveCoverage(history), Source: "Wayback Machine / Common Crawl",
		})
		add(models.TimelineEvent{
			At: history.LastSeen, Kind: "archive_last_seen", Meaning: "observed", EntityType: "domain", Entity: entity,
			Title: "Última observação no arquivo", Detail: timelineArchiveCoverage(history), Source: "Wayback Machine / Common Crawl",
		})
	}

	if web := job.DomainWeb; web != nil && web.TLS.Observed {
		entity := firstTimelineValue(web.Domain, job.Target)
		add(models.TimelineEvent{
			At: web.TLS.ValidFrom, Kind: "certificate_valid_from", Meaning: "validity", EntityType: "certificate", Entity: entity,
			Title: "Início da validade do certificado", Detail: web.TLS.Issuer, Source: "TLS", URL: web.FinalURL,
		})
		add(models.TimelineEvent{
			At: web.TLS.ValidTo, Kind: "certificate_valid_to", Meaning: "validity", EntityType: "certificate", Entity: entity,
			Title: "Fim da validade do certificado", Detail: web.TLS.Issuer, Source: "TLS", URL: web.FinalURL,
		})
	}

	if github := job.GitHub; github != nil && github.Found {
		add(models.TimelineEvent{
			At: parseTimelineDate(github.CreatedAt), Kind: "account_created", Meaning: "declared", EntityType: "account", Entity: "@" + github.Username,
			Title: "Conta do GitHub criada", Detail: github.Name, Source: "GitHub", URL: github.ProfileURL,
		})
		add(models.TimelineEvent{
			At: parseTimelineDate(github.UpdatedAt), Kind: "account_updated", Meaning: "declared", EntityType: "account", Entity: "@" + github.Username,
			Title: "Perfil do GitHub atualizado", Source: "GitHub", URL: github.ProfileURL,
		})
		for index, repository := range github.Repositories {
			if index >= 10 {
				break
			}
			add(models.TimelineEvent{
				At: parseTimelineDate(repository.CreatedAt), Kind: "repository_created", Meaning: "declared", EntityType: "repository", Entity: repository.FullName,
				Title: "Repositório criado", Detail: repository.Language, Source: "GitHub", URL: repository.URL,
			})
		}
	}

	if packages := job.Packages; packages != nil {
		for _, pkg := range packages.Packages {
			add(models.TimelineEvent{
				At: parseTimelineDate(pkg.FirstPublishedAt), Kind: "package_first_published", Meaning: "declared", EntityType: "package", Entity: pkg.Name,
				Title: "Pacote publicado pela primeira vez", Detail: pkg.Registry, Source: pkg.Registry, URL: pkg.URL,
			})
			if pkg.PublishedAt != pkg.FirstPublishedAt {
				add(models.TimelineEvent{
					At: parseTimelineDate(pkg.PublishedAt), Kind: "package_updated", Meaning: "declared", EntityType: "package", Entity: pkg.Name,
					Title: "Pacote atualizado", Detail: pkg.Version + " · " + pkg.Registry, Source: pkg.Registry, URL: pkg.URL,
				})
			}
		}
	}

	if stackOverflow := job.StackOverflow; stackOverflow != nil {
		for _, profile := range stackOverflow.Profiles {
			add(models.TimelineEvent{
				At: parseTimelineDate(profile.CreatedAt), Kind: "account_created", Meaning: "declared", EntityType: "account", Entity: profile.DisplayName,
				Title: "Conta do Stack Overflow criada", Detail: fmt.Sprintf("reputação %d", profile.Reputation), Source: "Stack Overflow", URL: profile.ProfileURL,
			})
		}
	}

	if breach := job.BreachReport; breach != nil {
		for _, item := range breach.Breaches {
			add(models.TimelineEvent{
				At: parseTimelineDate(item.BreachDate), Kind: "breach", Meaning: "declared", EntityType: "email", Entity: job.Target,
				Title: "Incidente público registrado", Detail: firstTimelineValue(item.Title, item.Name), Source: breach.Source,
			})
		}
	}

	if company := job.CNPJReport; company != nil && company.Status == models.CNPJStatusFound {
		entity := firstTimelineValue(company.TradeName, company.LegalName, company.FormattedCNPJ)
		add(models.TimelineEvent{
			At: parseTimelineDate(company.OpeningDate), Kind: "company_opened", Meaning: "declared", EntityType: "company", Entity: entity,
			Title: "Abertura da empresa", Detail: company.LegalName, Source: company.Source, URL: timelineProvenanceURL(company.Provenance, "opening_date"),
		})
		add(models.TimelineEvent{
			At: parseTimelineDate(company.StatusDate), Kind: "company_status", Meaning: "declared", EntityType: "company", Entity: entity,
			Title: "Situação cadastral atualizada", Detail: company.RegistrationStatus, Source: company.Source, URL: timelineProvenanceURL(company.Provenance, "registration_status"),
		})
	}

	events = deduplicateTimeline(events)
	sort.SliceStable(events, func(i, j int) bool {
		if events[i].At.Equal(events[j].At) {
			return events[i].Title < events[j].Title
		}
		return events[i].At.Before(events[j].At)
	})
	return events
}

func rdapTimelineLabels(action string) (kind, meaning, title string) {
	switch strings.ToLower(strings.TrimSpace(action)) {
	case "registration":
		return "domain_registered", "declared", "Domínio registrado"
	case "expiration":
		return "domain_expiration", "validity", "Expiração informada do domínio"
	case "last changed", "last update of rdap database":
		return "domain_updated", "declared", "Registro do domínio atualizado"
	default:
		return "domain_event", "declared", "Evento cadastral do domínio: " + strings.TrimSpace(action)
	}
}

func parseTimelineDate(value string) time.Time {
	value = strings.TrimSpace(value)
	for _, layout := range []string{time.RFC3339, "2006-01-02T15:04:05", "2006-01-02", "02/01/2006", "02/01/2006 15:04:05"} {
		if parsed, err := time.Parse(layout, value); err == nil {
			return parsed
		}
	}
	return time.Time{}
}

func deduplicateTimeline(events []models.TimelineEvent) []models.TimelineEvent {
	seen := make(map[string]struct{}, len(events))
	output := make([]models.TimelineEvent, 0, len(events))
	for _, event := range events {
		key := strings.Join([]string{event.At.UTC().Format(time.RFC3339), event.Kind, strings.ToLower(event.Entity), event.Source}, "\x00")
		if _, exists := seen[key]; exists {
			continue
		}
		seen[key] = struct{}{}
		output = append(output, event)
	}
	return output
}

func timelineArchiveCoverage(history *models.DomainHistoryReport) string {
	if history == nil {
		return ""
	}
	return fmt.Sprintf("%d URL(s) na amostra pública", len(history.URLs))
}

func timelineProvenanceURL(provenance map[string]models.FieldProvenance, field string) string {
	if item, ok := provenance[field]; ok {
		return item.URL
	}
	for _, item := range provenance {
		if item.URL != "" {
			return item.URL
		}
	}
	return ""
}

func firstTimelineValue(values ...string) string {
	for _, value := range values {
		if strings.TrimSpace(value) != "" {
			return strings.TrimSpace(value)
		}
	}
	return ""
}
