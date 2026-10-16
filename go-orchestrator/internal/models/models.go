package models

import "time"

type EvidenceState string

const (
	EvidenceObserved     EvidenceState = "observed"
	EvidenceVerified     EvidenceState = "verified"
	EvidenceCorroborated EvidenceState = "corroborated"
	EvidenceDerived      EvidenceState = "derived"
	EvidenceContradicted EvidenceState = "contradicted"
)

type TargetType string

type InvestigationMode string

const (
	ModeDirect InvestigationMode = "direct"
	ModeGuided InvestigationMode = "guided"
)

const (
	TargetUnknown    TargetType = "unknown"
	TargetUsername   TargetType = "username"
	TargetIdentifier TargetType = "identifier"
	TargetDomain     TargetType = "domain"
	TargetPerson     TargetType = "person"
	TargetEmail      TargetType = "email"
	TargetCPF        TargetType = "cpf"
	TargetCNPJ       TargetType = "cnpj"
)

// PersonTarget guarda somente o contexto fornecido pelo usuário. Esses dados
// ajudam a separar homônimos; o sistema não inventa dicas ausentes.
type PersonTarget struct {
	FullName     string   `json:"full_name"`
	City         string   `json:"city,omitempty"`
	State        string   `json:"state,omitempty"`
	Country      string   `json:"country,omitempty"`
	Organization string   `json:"organization,omitempty"`
	Usernames    []string `json:"usernames,omitempty"`
	Domains      []string `json:"domains,omitempty"`
	KnownURLs    []string `json:"known_urls,omitempty"`
}

type Target struct {
	Type           TargetType        `json:"type"`
	Value          string            `json:"value"`
	SensitiveValue string            `json:"-"`
	Person         *PersonTarget     `json:"person,omitempty"`
	Mode           InvestigationMode `json:"mode,omitempty"`
}

// JobStatus representa o estado de uma investigação em andamento.
type JobStatus string

const (
	StatusPending JobStatus = "pending"
	StatusRunning JobStatus = "running"
	StatusDone    JobStatus = "done"
	StatusFailed  JobStatus = "failed"
)

// InvestigateRequest é o payload de entrada: o que o usuário quer investigar.
type InvestigateRequest struct {
	Target        string            `json:"target"`
	TargetType    TargetType        `json:"target_type,omitempty"`
	Context       *PersonTarget     `json:"context,omitempty"`
	CPFAuthorized bool              `json:"cpf_authorized,omitempty"`
	Mode          InvestigationMode `json:"mode,omitempty"`
}

type GuidedFacetValue struct {
	Value        string   `json:"value"`
	Count        int      `json:"count"`
	CandidateIDs []string `json:"candidate_ids"`
}

type GuidedFacet struct {
	Key    string             `json:"key"`
	Label  string             `json:"label"`
	Values []GuidedFacetValue `json:"values"`
}

type GuidedInvestigation struct {
	Facets            []GuidedFacet       `json:"facets,omitempty"`
	AppliedFilters    map[string][]string `json:"applied_filters,omitempty"`
	SuggestedFacet    string              `json:"suggested_facet,omitempty"`
	SuggestedQuestion string              `json:"suggested_question,omitempty"`
}

// ModuleResult é o resultado bruto de um único coletor (web search, scraper, API).
type ModuleResult struct {
	Source     string    `json:"source"` // ex: "http:linkedin", "github_people", "crtsh"
	URL        string    `json:"url,omitempty"`
	Data       any       `json:"data"`
	FetchedAt  time.Time `json:"fetched_at"`
	DurationMS int64     `json:"duration_ms,omitempty"`
	Error      string    `json:"error,omitempty"`
}

// SourceState separa a disponibilidade da fonte do resultado investigativo.
// "no_result" significa que a fonte respondeu, mas não confirmou o alvo.
type SourceState string

const (
	SourceUnchecked   SourceState = "unchecked"
	SourceUnavailable SourceState = "unavailable"
	SourceNoResult    SourceState = "no_result"
	SourceUnconfirmed SourceState = "unconfirmed"
	SourceConfirmed   SourceState = "confirmed"
)

// SourceHealth registra somente telemetria operacional agregada. O alvo
// consultado e o conteúdo retornado nunca entram neste diagnóstico.
type SourceHealth struct {
	ID                  string       `json:"id"`
	Label               string       `json:"label"`
	Group               string       `json:"group"`
	TargetTypes         []TargetType `json:"target_types"`
	State               SourceState  `json:"state"`
	LastCheckedAt       string       `json:"last_checked_at,omitempty"`
	LatencyMS           int64        `json:"latency_ms,omitempty"`
	Checks              int          `json:"checks"`
	Failures            int          `json:"failures"`
	ConsecutiveFailures int          `json:"consecutive_failures"`
	Message             string       `json:"message,omitempty"`
}

type SourceHealthSummary struct {
	GeneratedAt time.Time      `json:"generated_at"`
	Total       int            `json:"total"`
	Checked     int            `json:"checked"`
	Online      int            `json:"online"`
	Unavailable int            `json:"unavailable"`
	Sources     []SourceHealth `json:"sources"`
}

type DomainDNSReport struct {
	Domain       string           `json:"domain"`
	Resolved     bool             `json:"resolved"`
	CNAME        string           `json:"cname,omitempty"`
	IPv4         []string         `json:"ipv4,omitempty"`
	IPv6         []string         `json:"ipv6,omitempty"`
	MX           []DomainMXRecord `json:"mx,omitempty"`
	NameServers  []string         `json:"name_servers,omitempty"`
	TXT          []string         `json:"txt,omitempty"`
	CAA          []string         `json:"caa,omitempty"`
	SOA          string           `json:"soa,omitempty"`
	SPF          []string         `json:"spf,omitempty"`
	DMARC        []string         `json:"dmarc,omitempty"`
	MTASTS       []string         `json:"mta_sts,omitempty"`
	TLSReporting []string         `json:"tls_reporting,omitempty"`
	DNSSECStatus string           `json:"dnssec_status"`
	CheckedAt    time.Time        `json:"checked_at"`
}

type DomainMXRecord struct {
	Host       string `json:"host"`
	Preference uint16 `json:"preference"`
}

type DomainTLSReport struct {
	Observed  bool      `json:"observed"`
	Version   string    `json:"version,omitempty"`
	Issuer    string    `json:"issuer,omitempty"`
	Subject   string    `json:"subject,omitempty"`
	ValidFrom time.Time `json:"valid_from,omitempty"`
	ValidTo   time.Time `json:"valid_to,omitempty"`
	DNSNames  []string  `json:"dns_names,omitempty"`
}

type DomainPublicFile struct {
	URL     string   `json:"url"`
	Present bool     `json:"present"`
	Status  int      `json:"status,omitempty"`
	Values  []string `json:"values,omitempty"`
}

type DomainWebReport struct {
	Domain        string            `json:"domain"`
	Reachable     bool              `json:"reachable"`
	FinalURL      string            `json:"final_url,omitempty"`
	HTTPStatus    int               `json:"http_status,omitempty"`
	Redirects     []string          `json:"redirects,omitempty"`
	Title         string            `json:"title,omitempty"`
	Generator     string            `json:"generator,omitempty"`
	Headers       map[string]string `json:"headers,omitempty"`
	TLS           DomainTLSReport   `json:"tls"`
	SecurityTXT   DomainPublicFile  `json:"security_txt"`
	RobotsTXT     DomainPublicFile  `json:"robots_txt"`
	Sitemap       DomainPublicFile  `json:"sitemap"`
	CheckedAt     time.Time         `json:"checked_at"`
	ObservedError string            `json:"observed_error,omitempty"`
}

type DomainRegistrationEvent struct {
	Action string    `json:"action"`
	Date   time.Time `json:"date"`
}

type DomainRegistrationReport struct {
	Domain           string                    `json:"domain"`
	RegisteredDomain string                    `json:"registered_domain,omitempty"`
	Found            bool                      `json:"found"`
	Handle           string                    `json:"handle,omitempty"`
	Registrar        string                    `json:"registrar,omitempty"`
	RegistrarHandle  string                    `json:"registrar_handle,omitempty"`
	Statuses         []string                  `json:"statuses,omitempty"`
	NameServers      []string                  `json:"name_servers,omitempty"`
	Events           []DomainRegistrationEvent `json:"events,omitempty"`
	DelegationSigned bool                      `json:"delegation_signed"`
	SourceURL        string                    `json:"source_url,omitempty"`
	CheckedAt        time.Time                 `json:"checked_at"`
	ObservedError    string                    `json:"observed_error,omitempty"`
}

type DomainNetworkAddress struct {
	Address string   `json:"address"`
	Prefix  string   `json:"prefix,omitempty"`
	ASNs    []uint32 `json:"asns,omitempty"`
}

type DomainASN struct {
	Number      uint32 `json:"number"`
	Holder      string `json:"holder,omitempty"`
	Announced   bool   `json:"announced"`
	Registry    string `json:"registry,omitempty"`
	Description string `json:"description,omitempty"`
}

type DomainInfrastructureReport struct {
	Domain         string                 `json:"domain"`
	Addresses      []DomainNetworkAddress `json:"addresses,omitempty"`
	ASNs           []DomainASN            `json:"asns,omitempty"`
	ObservedErrors []string               `json:"observed_errors,omitempty"`
	CheckedAt      time.Time              `json:"checked_at"`
}

type DomainHistoricalURL struct {
	URL        string    `json:"url"`
	Host       string    `json:"host"`
	FirstSeen  time.Time `json:"first_seen"`
	LastSeen   time.Time `json:"last_seen"`
	Captures   int       `json:"captures"`
	StatusCode int       `json:"status_code,omitempty"`
	MIMEType   string    `json:"mime_type,omitempty"`
	Sources    []string  `json:"sources"`
	ArchiveURL string    `json:"archive_url,omitempty"`
}

// DomainHistoryReport reúne somente metadados de índices públicos. Uma URL
// observada em arquivo pode não existir mais e não é tratada como verificação
// do estado atual do site.
type DomainHistoryReport struct {
	Domain          string                `json:"domain"`
	URLs            []DomainHistoricalURL `json:"urls,omitempty"`
	HistoricalHosts []string              `json:"historical_hosts,omitempty"`
	FirstSeen       time.Time             `json:"first_seen,omitempty"`
	LastSeen        time.Time             `json:"last_seen,omitempty"`
	SourceCounts    map[string]int        `json:"source_counts,omitempty"`
	ObservedErrors  []string              `json:"observed_errors,omitempty"`
	CheckedAt       time.Time             `json:"checked_at"`
}

// PublicDocument contém somente metadados e indicadores extraídos de um
// arquivo já publicado pelo domínio. O conteúdo integral nunca é persistido.
type PublicDocument struct {
	URL        string   `json:"url"`
	Filename   string   `json:"filename,omitempty"`
	Format     string   `json:"format"`
	MIMEType   string   `json:"mime_type,omitempty"`
	Size       int64    `json:"size"`
	SHA256     string   `json:"sha256"`
	Title      string   `json:"title,omitempty"`
	Author     string   `json:"author,omitempty"`
	Subject    string   `json:"subject,omitempty"`
	Creator    string   `json:"creator,omitempty"`
	Producer   string   `json:"producer,omitempty"`
	CreatedAt  string   `json:"created_at,omitempty"`
	ModifiedAt string   `json:"modified_at,omitempty"`
	Emails     []string `json:"emails,omitempty"`
	Domains    []string `json:"domains,omitempty"`
	Links      []string `json:"links,omitempty"`
	Source     string   `json:"source"`
}

type DocumentMetadataReport struct {
	Domain         string           `json:"domain"`
	Documents      []PublicDocument `json:"documents,omitempty"`
	CandidateCount int              `json:"candidate_count"`
	SkippedCount   int              `json:"skipped_count"`
	ObservedErrors []string         `json:"observed_errors,omitempty"`
	CheckedAt      time.Time        `json:"checked_at"`
}

// Finding é um dado já normalizado e deduplicado, pronto pra entrar na correlação.
type Finding struct {
	Type         string               `json:"type"` // ex: "email", "username", "breach", "profile_url"
	Value        string               `json:"value"`
	Sources      []string             `json:"sources"`    // de quais módulos esse finding veio (após dedup)
	Confidence   float64              `json:"confidence"` // score simples por enquanto, refina depois
	State        EvidenceState        `json:"state"`
	Correlations []FindingCorrelation `json:"correlations,omitempty"`
	Passports    []EvidencePassport   `json:"passports,omitempty"`
	FetchedAt    time.Time            `json:"fetched_at"`
}

// EvidencePassport permite verificar de onde veio um fato normalizado sem
// preservar a resposta bruta da fonte. O hash representa o fato sanitizado.
type EvidencePassport struct {
	ID               string        `json:"id"`
	Source           string        `json:"source"`
	SourceURL        string        `json:"source_url,omitempty"`
	EntityType       string        `json:"entity_type"`
	EntityValue      string        `json:"entity_value"`
	State            EvidenceState `json:"state"`
	ObservedAt       time.Time     `json:"observed_at"`
	FreshUntil       time.Time     `json:"fresh_until"`
	ContentSHA256    string        `json:"content_sha256"`
	CollectorVersion string        `json:"collector_version"`
	RuleVersion      string        `json:"rule_version"`
}

// SourceCoverage é a matriz daquela investigação, diferente do diagnóstico
// global: informa inclusive fontes que responderam sem encontrar o alvo.
type SourceCoverage struct {
	ID          string      `json:"id"`
	Label       string      `json:"label"`
	Group       string      `json:"group"`
	State       SourceState `json:"state"`
	CheckedAt   time.Time   `json:"checked_at"`
	DurationMS  int64       `json:"duration_ms,omitempty"`
	ResultCount int         `json:"result_count"`
	Message     string      `json:"message,omitempty"`
}

type FindingCorrelation struct {
	Kind               string   `json:"kind"`
	Signal             string   `json:"signal"`
	RelatedValues      []string `json:"related_values"`
	IndependentSources int      `json:"independent_sources"`
	ConfidenceDelta    float64  `json:"confidence_delta"`
}

// Evidence é uma ocorrência pública coletada. O score final é calculado pelo
// resolvedor, e não por cada fonte isoladamente.
type Evidence struct {
	Source      string            `json:"source"`
	URL         string            `json:"url"`
	Title       string            `json:"title,omitempty"`
	Snippet     string            `json:"snippet,omitempty"`
	MatchedName string            `json:"matched_name,omitempty"`
	Signals     map[string]string `json:"signals,omitempty"`
	Reliability float64           `json:"reliability"`
	State       EvidenceState     `json:"state"`
	ObservedAt  time.Time         `json:"observed_at"`
	Passport    *EvidencePassport `json:"passport,omitempty"`
}

type PersonCandidate struct {
	ID               string              `json:"id"`
	DisplayName      string              `json:"display_name"`
	Evidence         []Evidence          `json:"evidence"`
	Score            float64             `json:"score"`
	ScoreVersion     string              `json:"score_version"`
	ScoreBreakdown   map[string]float64  `json:"score_breakdown"`
	ScoreReasons     []ScoreContribution `json:"score_reasons,omitempty"`
	Assessment       string              `json:"assessment"`
	AssessmentReason string              `json:"assessment_reason"`
	Contradictions   []string            `json:"contradictions,omitempty"`
}

// ScoreContribution torna cada parcela da pontuação auditável. Points pode ser
// negativo quando uma regra reduz a compatibilidade do candidato.
type ScoreContribution struct {
	Rule   string  `json:"rule"`
	Label  string  `json:"label"`
	Points float64 `json:"points"`
	Detail string  `json:"detail,omitempty"`
}

// BreachLookupStatus descreve somente o estado da consulta de exposição. Um
// resultado positivo não é um indicador de má reputação do titular.
type BreachLookupStatus string

const (
	BreachStatusFound    BreachLookupStatus = "found"
	BreachStatusNotFound BreachLookupStatus = "not_found"
	BreachStatusError    BreachLookupStatus = "error"
)

// EmailBreach contém apenas metadados públicos do incidente. O sistema nunca
// solicita nem armazena credenciais ou o conteúdo do vazamento.
type EmailBreach struct {
	Name             string   `json:"name"`
	Title            string   `json:"title,omitempty"`
	Domain           string   `json:"domain,omitempty"`
	BreachDate       string   `json:"breach_date,omitempty"`
	AddedDate        string   `json:"added_date,omitempty"`
	DataClasses      []string `json:"data_classes,omitempty"`
	PasswordsExposed bool     `json:"passwords_exposed"`
	Verified         bool     `json:"verified"`
	Sensitive        bool     `json:"sensitive"`
}

type EmailBreachReport struct {
	Status          BreachLookupStatus `json:"status"`
	Source          string             `json:"source"`
	CheckedAt       time.Time          `json:"checked_at"`
	Count           int                `json:"count"`
	FirstBreachDate string             `json:"first_breach_date,omitempty"`
	LastBreachDate  string             `json:"last_breach_date,omitempty"`
	Breaches        []EmailBreach      `json:"breaches,omitempty"`
	Message         string             `json:"message,omitempty"`
}

type EmailAnalysis struct {
	Original          string    `json:"original"`
	Normalized        string    `json:"normalized"`
	ComparisonKey     string    `json:"comparison_key"`
	LocalPart         string    `json:"local_part"`
	Domain            string    `json:"domain"`
	DomainType        string    `json:"domain_type"`
	MXStatus          string    `json:"mx_status"`
	ReceivesEmail     bool      `json:"receives_email"`
	MXHosts           []string  `json:"mx_hosts,omitempty"`
	FallbackAddresses []string  `json:"fallback_addresses,omitempty"`
	UsernameCandidate string    `json:"username_candidate,omitempty"`
	SuggestedPivot    string    `json:"suggested_pivot"`
	CheckedAt         time.Time `json:"checked_at"`
}

type PublicAccount struct {
	Service string `json:"service"`
	Label   string `json:"label,omitempty"`
	URL     string `json:"url"`
}

type EmailProfile struct {
	Source             string          `json:"source"`
	Kind               string          `json:"kind,omitempty"`
	DisplayName        string          `json:"display_name,omitempty"`
	Username           string          `json:"username,omitempty"`
	Identifier         string          `json:"identifier,omitempty"`
	ProfileURL         string          `json:"profile_url"`
	AvatarURL          string          `json:"avatar_url,omitempty"`
	Bio                string          `json:"bio,omitempty"`
	Location           string          `json:"location,omitempty"`
	Company            string          `json:"company,omitempty"`
	Accounts           []PublicAccount `json:"accounts,omitempty"`
	EmailAccountScore  float64         `json:"email_account_score"`
	AccountPersonScore float64         `json:"account_person_score"`
	Confidence         float64         `json:"confidence"` // compatibilidade: associação email-conta
}

type CNPJLookupStatus string

const (
	CNPJStatusFound    CNPJLookupStatus = "found"
	CNPJStatusNotFound CNPJLookupStatus = "not_found"
	CNPJStatusError    CNPJLookupStatus = "error"
)

type CNPJActivity struct {
	Code        int    `json:"code"`
	Description string `json:"description"`
}

type CNPJAddress struct {
	Street       string `json:"street,omitempty"`
	Number       string `json:"number,omitempty"`
	Complement   string `json:"complement,omitempty"`
	Neighborhood string `json:"neighborhood,omitempty"`
	City         string `json:"city,omitempty"`
	State        string `json:"state,omitempty"`
	PostalCode   string `json:"postal_code,omitempty"`
}

type FieldProvenance struct {
	Source     string    `json:"source"`
	URL        string    `json:"url,omitempty"`
	ObservedAt time.Time `json:"observed_at"`
}

type CNPJReport struct {
	Status              CNPJLookupStatus           `json:"status"`
	Source              string                     `json:"source"`
	CheckedAt           time.Time                  `json:"checked_at"`
	CNPJ                string                     `json:"cnpj"`
	FormattedCNPJ       string                     `json:"formatted_cnpj"`
	LegalName           string                     `json:"legal_name,omitempty"`
	TradeName           string                     `json:"trade_name,omitempty"`
	RegistrationStatus  string                     `json:"registration_status,omitempty"`
	StatusDate          string                     `json:"status_date,omitempty"`
	OpeningDate         string                     `json:"opening_date,omitempty"`
	BranchType          string                     `json:"branch_type,omitempty"`
	LegalNature         string                     `json:"legal_nature,omitempty"`
	CompanySize         string                     `json:"company_size,omitempty"`
	InstitutionalDomain string                     `json:"institutional_domain,omitempty"`
	ShareCapital        float64                    `json:"share_capital,omitempty"`
	PrimaryActivity     CNPJActivity               `json:"primary_activity"`
	SecondaryActivities []CNPJActivity             `json:"secondary_activities,omitempty"`
	Address             CNPJAddress                `json:"address"`
	Provenance          map[string]FieldProvenance `json:"provenance,omitempty"`
	Message             string                     `json:"message,omitempty"`
}

// CPFReport registra somente o resultado da validação matemática local. O
// número completo nunca é serializado, consultado na rede ou mantido no job.
type CPFReport struct {
	Valid      bool      `json:"valid"`
	MaskedCPF  string    `json:"masked_cpf"`
	Source     string    `json:"source"`
	CheckedAt  time.Time `json:"checked_at"`
	NetworkUse bool      `json:"network_use"`
	Message    string    `json:"message"`
}

type GitHubOrganization struct {
	Login       string `json:"login"`
	URL         string `json:"url"`
	AvatarURL   string `json:"avatar_url,omitempty"`
	Description string `json:"description,omitempty"`
}

type GitHubRepository struct {
	Name        string `json:"name"`
	FullName    string `json:"full_name"`
	URL         string `json:"url"`
	Description string `json:"description,omitempty"`
	Language    string `json:"language,omitempty"`
	Stars       int    `json:"stars"`
	Forks       int    `json:"forks"`
	Fork        bool   `json:"fork"`
	Archived    bool   `json:"archived"`
	CreatedAt   string `json:"created_at,omitempty"`
	UpdatedAt   string `json:"updated_at,omitempty"`
}

type GitHubPublicKey struct {
	Kind        string `json:"kind"`
	ID          int64  `json:"id"`
	Fingerprint string `json:"fingerprint"`
	CreatedAt   string `json:"created_at,omitempty"`
	ExpiresAt   string `json:"expires_at,omitempty"`
	Revoked     bool   `json:"revoked,omitempty"`
}

type GitHubCommitSignature struct {
	Repository string `json:"repository"`
	SHA        string `json:"sha"`
	URL        string `json:"url"`
	Verified   bool   `json:"verified"`
	Reason     string `json:"reason,omitempty"`
	Date       string `json:"date,omitempty"`
}

// GitHubIntelligenceReport reúne apenas metadados públicos. Chaves são
// representadas por fingerprint/ID; o material criptográfico não é persistido.
type GitHubIntelligenceReport struct {
	Found             bool                    `json:"found"`
	Username          string                  `json:"username"`
	Name              string                  `json:"name,omitempty"`
	ProfileURL        string                  `json:"profile_url,omitempty"`
	AvatarURL         string                  `json:"avatar_url,omitempty"`
	Bio               string                  `json:"bio,omitempty"`
	Company           string                  `json:"company,omitempty"`
	Location          string                  `json:"location,omitempty"`
	Blog              string                  `json:"blog,omitempty"`
	Followers         int                     `json:"followers"`
	Following         int                     `json:"following"`
	PublicRepos       int                     `json:"public_repos"`
	CreatedAt         string                  `json:"created_at,omitempty"`
	UpdatedAt         string                  `json:"updated_at,omitempty"`
	Organizations     []GitHubOrganization    `json:"organizations,omitempty"`
	Repositories      []GitHubRepository      `json:"repositories,omitempty"`
	Languages         map[string]int          `json:"languages,omitempty"`
	Keys              []GitHubPublicKey       `json:"keys,omitempty"`
	CommitSignatures  []GitHubCommitSignature `json:"commit_signatures,omitempty"`
	VerifiedCommits   int                     `json:"verified_commits"`
	UnverifiedCommits int                     `json:"unverified_commits"`
	CheckedAt         time.Time               `json:"checked_at"`
	ObservedErrors    []string                `json:"observed_errors,omitempty"`
}

// PublicPackage registra somente metadados publicados pelos próprios registros.
// A associação ao username é uma evidência de conta técnica, não de identidade civil.
type PublicPackage struct {
	Registry         string   `json:"registry"`
	Name             string   `json:"name"`
	Version          string   `json:"version,omitempty"`
	Description      string   `json:"description,omitempty"`
	URL              string   `json:"url"`
	RepositoryURL    string   `json:"repository_url,omitempty"`
	Maintainers      []string `json:"maintainers,omitempty"`
	MatchType        string   `json:"match_type"`
	FirstPublishedAt string   `json:"first_published_at,omitempty"`
	PublishedAt      string   `json:"published_at,omitempty"`
	Downloads        int64    `json:"downloads,omitempty"`
}

type PackageRegistryStatus struct {
	Registry string `json:"registry"`
	Status   string `json:"status"`
	Count    int    `json:"count"`
	URL      string `json:"url,omitempty"`
	Error    string `json:"error,omitempty"`
}

type PackageIntelligenceReport struct {
	Username       string                  `json:"username"`
	Packages       []PublicPackage         `json:"packages,omitempty"`
	Registries     []PackageRegistryStatus `json:"registries"`
	CheckedAt      time.Time               `json:"checked_at"`
	ObservedErrors []string                `json:"observed_errors,omitempty"`
}

// StackOverflowProfile representa uma conta pública encontrada por nome exato
// ou por um link público que aponta para o mesmo username em outra plataforma.
// O resultado continua sendo candidato: nomes de exibição não são identificadores.
type StackOverflowProfile struct {
	UserID       int64    `json:"user_id"`
	DisplayName  string   `json:"display_name"`
	ProfileURL   string   `json:"profile_url"`
	WebsiteURL   string   `json:"website_url,omitempty"`
	ProfileImage string   `json:"profile_image,omitempty"`
	Reputation   int64    `json:"reputation"`
	BadgesGold   int      `json:"badges_gold"`
	BadgesSilver int      `json:"badges_silver"`
	BadgesBronze int      `json:"badges_bronze"`
	CreatedAt    string   `json:"created_at,omitempty"`
	LastAccessAt string   `json:"last_access_at,omitempty"`
	MatchType    string   `json:"match_type"`
	MatchReason  string   `json:"match_reason"`
	Confidence   float64  `json:"confidence"`
	Tags         []string `json:"tags,omitempty"`
}

type StackOverflowReport struct {
	Query          string                 `json:"query"`
	Status         string                 `json:"status"`
	Profiles       []StackOverflowProfile `json:"profiles,omitempty"`
	CheckedAt      time.Time              `json:"checked_at"`
	QuotaRemaining int                    `json:"quota_remaining,omitempty"`
	BackoffSeconds int                    `json:"backoff_seconds,omitempty"`
}

// TimelineEvent representa uma data publicada por uma fonte ou uma observação
// histórica. Meaning deixa explícito se a data foi declarada, observada ou se
// representa apenas uma janela de validade técnica.
type TimelineEvent struct {
	At         time.Time     `json:"at"`
	Kind       string        `json:"kind"`
	Meaning    string        `json:"meaning"`
	EntityType string        `json:"entity_type"`
	Entity     string        `json:"entity"`
	Title      string        `json:"title"`
	Detail     string        `json:"detail,omitempty"`
	Source     string        `json:"source"`
	URL        string        `json:"url,omitempty"`
	State      EvidenceState `json:"state"`
}

// JobProgress permite que a interface acompanhe coletores demorados sem
// esperar o relatório inteiro ficar pronto.
type JobProgress struct {
	Checked     int `json:"checked"`
	Total       int `json:"total"`
	Found       int `json:"found"`
	NotFound    int `json:"not_found"`
	Unconfirmed int `json:"unconfirmed"`
	Blocked     int `json:"blocked"`
	Errors      int `json:"errors"`
}

// PivotProgress torna explícitos os limites do fan-out derivado. O orçamento
// conta alvos derivados, não o número de collectors executados para cada alvo.
type PivotProgress struct {
	MaxDepth         int `json:"max_depth"`
	TargetBudget     int `json:"target_budget"`
	Scheduled        int `json:"scheduled"`
	Completed        int `json:"completed"`
	DeepestLevel     int `json:"deepest_level"`
	SkippedDuplicate int `json:"skipped_duplicate"`
	SkippedBudget    int `json:"skipped_budget"`
	SkippedDepth     int `json:"skipped_depth"`
}

// Job representa uma investigação completa, do disparo até o relatório final.
type Job struct {
	ID            string                      `json:"id"`
	Target        string                      `json:"target"`
	TargetType    TargetType                  `json:"target_type"`
	Person        *PersonTarget               `json:"person,omitempty"`
	Mode          InvestigationMode           `json:"mode"`
	Guided        *GuidedInvestigation        `json:"guided,omitempty"`
	Status        JobStatus                   `json:"status"`
	CreatedAt     time.Time                   `json:"created_at"`
	UpdatedAt     time.Time                   `json:"updated_at"`
	Raw           []ModuleResult              `json:"raw,omitempty"`
	Findings      []Finding                   `json:"findings,omitempty"`
	Evidence      []Evidence                  `json:"evidence,omitempty"`
	Candidates    []PersonCandidate           `json:"candidates,omitempty"`
	BreachReport  *EmailBreachReport          `json:"breach_report,omitempty"`
	EmailAnalysis *EmailAnalysis              `json:"email_analysis,omitempty"`
	CPFReport     *CPFReport                  `json:"cpf_report,omitempty"`
	CNPJReport    *CNPJReport                 `json:"cnpj_report,omitempty"`
	DomainDNS     *DomainDNSReport            `json:"domain_dns,omitempty"`
	DomainWeb     *DomainWebReport            `json:"domain_web,omitempty"`
	DomainRDAP    *DomainRegistrationReport   `json:"domain_rdap,omitempty"`
	DomainNetwork *DomainInfrastructureReport `json:"domain_network,omitempty"`
	DomainHistory *DomainHistoryReport        `json:"domain_history,omitempty"`
	Documents     *DocumentMetadataReport     `json:"documents,omitempty"`
	GitHub        *GitHubIntelligenceReport   `json:"github,omitempty"`
	Packages      *PackageIntelligenceReport  `json:"packages,omitempty"`
	StackOverflow *StackOverflowReport        `json:"stack_overflow,omitempty"`
	Timeline      []TimelineEvent             `json:"timeline,omitempty"`
	Coverage      []SourceCoverage            `json:"coverage,omitempty"`
	Progress      JobProgress                 `json:"progress"`
	Pivots        PivotProgress               `json:"pivots"`
	Error         string                      `json:"error,omitempty"`
}

// UsernameProfile registra o resultado de uma plataforma individual. Manter
// também as tentativas sem sucesso no relatório bruto permite distinguir um
// perfil inexistente de uma fonte que bloqueou ou não respondeu à consulta.
type UsernameProfile struct {
	Platform    string `json:"platform"`
	Category    string `json:"category"`
	URL         string `json:"url"`
	ResolvedURL string `json:"resolved_url,omitempty"`
	Status      string `json:"status"` // found, not_found, unconfirmed, blocked ou error
	HTTPStatus  int    `json:"http_status,omitempty"`
	Error       string `json:"error,omitempty"`
}
