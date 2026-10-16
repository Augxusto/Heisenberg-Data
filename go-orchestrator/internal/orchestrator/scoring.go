package orchestrator

import (
	"fmt"
	"math"
	"strings"
	"unicode"

	"github.com/ovrride404/osint-orchestrator/internal/models"
)

const personScoreVersion = "person-score-1.0"

type scoreAccumulator struct {
	breakdown map[string]float64
	reasons   []models.ScoreContribution
}

func (score *scoreAccumulator) set(rule, label string, points float64, detail string) {
	if points == 0 || score.breakdown[rule] == points {
		return
	}
	score.breakdown[rule] = points
	contribution := models.ScoreContribution{Rule: rule, Label: label, Points: points, Detail: detail}
	for index := range score.reasons {
		if score.reasons[index].Rule == rule {
			score.reasons[index] = contribution
			return
		}
	}
	score.reasons = append(score.reasons, contribution)
}

func scorePersonCandidate(target models.PersonTarget, candidate *models.PersonCandidate) {
	accumulator := scoreAccumulator{breakdown: map[string]float64{}}
	contradictions := make([]string, 0)
	bestName := 0.0
	sources := make(map[string]bool)
	usernamePlatforms := make(map[string]bool)
	matchedUsername := ""

	for index := range candidate.Evidence {
		item := &candidate.Evidence[index]
		sources[item.Source] = true
		if item.State == "" {
			item.State = models.EvidenceObserved
		}
		if similarity := nameSimilarity(target.FullName, item.MatchedName); similarity > bestName {
			bestName = similarity
		}
		reliability := minFloat(15, accumulator.breakdown["confiabilidade_fontes"]+5*item.Reliability)
		accumulator.set("confiabilidade_fontes", "qualidade das fontes", reliability, fmt.Sprintf("%d fonte(s) observada(s)", len(sources)))
		if signalContains(target.City, item.Signals["city"]) {
			accumulator.set("cidade", "cidade compatível", 15, item.Signals["city"])
		}
		if signalContains(target.Organization, item.Signals["organization"]) {
			accumulator.set("organizacao", "organização compatível", 20, item.Signals["organization"])
		}
		for _, username := range target.Usernames {
			if signalMatches(username, item.Signals["username"]) {
				matchedUsername = username
				usernamePlatforms[item.Source] = true
				item.State = models.EvidenceVerified
			}
		}
		for _, domain := range target.Domains {
			if signalContains(domain, item.Signals["domain"]) {
				accumulator.set("dominio", "domínio compatível", 20, item.Signals["domain"])
			}
		}
		for _, knownURL := range target.KnownURLs {
			if canonicalEvidenceURL(knownURL) == canonicalEvidenceURL(item.URL) {
				accumulator.set("url_conhecida", "URL fornecida pelo usuário", 30, item.URL)
				item.State = models.EvidenceVerified
			}
		}
		if target.City != "" && item.Signals["city"] != "" && !signalContains(target.City, item.Signals["city"]) {
			accumulator.set("contradicoes", "contexto divergente", -30, "cidade: "+item.Signals["city"])
			contradictions = append(contradictions, "cidade divergente: "+item.Signals["city"])
			item.State = models.EvidenceContradicted
		}
	}

	accumulator.set("similaridade_nome", "similaridade do nome", 25*bestName, fmt.Sprintf("%.0f%% de semelhança", bestName*100))
	if matchedUsername != "" {
		rarity := usernameRarity(matchedUsername, len(usernamePlatforms))
		accumulator.set("username", "username compatível", 25*rarity, fmt.Sprintf("raridade estimada %.0f%% em %d fonte(s)", rarity*100, len(usernamePlatforms)))
	}
	if penalty := commonNamePenalty(target.FullName); penalty < 0 {
		accumulator.set("nome_comum", "prior de nome comum", penalty, "nome com baixo poder de distinção; contexto adicional é necessário")
	}
	if len(sources) > 1 {
		accumulator.set("corroboracao", "fontes independentes", minFloat(15, float64(len(sources)-1)*7.5), fmt.Sprintf("%d fontes", len(sources)))
		for index := range candidate.Evidence {
			if candidate.Evidence[index].State != models.EvidenceContradicted {
				candidate.Evidence[index].State = models.EvidenceCorroborated
			}
		}
	}

	total := 0.0
	for _, value := range accumulator.breakdown {
		total += value
	}
	if len(sources) <= 1 && total > 69 {
		accumulator.set("teto_fonte_unica", "limite por fonte única", 69-total, "uma única fonte não sustenta confiança alta")
		total = 69
	}
	total = math.Max(0, math.Min(100, total))
	candidate.Score = float64(int(total+0.5)) / 100
	candidate.ScoreVersion = personScoreVersion
	candidate.ScoreBreakdown = accumulator.breakdown
	candidate.ScoreReasons = accumulator.reasons
	candidate.Contradictions = uniqueStrings(contradictions)
}

func assessCandidateSet(candidates []models.PersonCandidate) {
	for index := range candidates {
		candidate := &candidates[index]
		sources := make(map[string]bool)
		for _, evidence := range candidate.Evidence {
			sources[evidence.Source] = true
		}
		switch {
		case candidate.Score >= .75 && len(sources) > 1 && len(candidate.Contradictions) == 0:
			candidate.Assessment = "supported_match"
			candidate.AssessmentReason = "compatibilidade sustentada por fontes independentes; requer revisão humana"
		case candidate.Score >= .5:
			candidate.Assessment = "possible_match"
			candidate.AssessmentReason = "há sinais compatíveis, mas eles não bastam para confirmar identidade"
		default:
			candidate.Assessment = "indeterminate"
			candidate.AssessmentReason = "as fontes públicas disponíveis não distinguem este candidato"
		}
	}
	if len(candidates) > 1 && candidates[0].Score-candidates[1].Score < .1 {
		for index := 0; index < 2; index++ {
			candidates[index].Assessment = "indeterminate"
			candidates[index].AssessmentReason = "os dois primeiros candidatos têm pontuações próximas; informe mais contexto"
		}
	}
}

func usernameRarity(value string, observedPlatforms int) float64 {
	value = normalizeUsername(value)
	if value == "" {
		return .35
	}
	counts := make(map[rune]float64)
	runes := []rune(value)
	for _, char := range runes {
		counts[char]++
	}
	entropy := 0.0
	for _, count := range counts {
		probability := count / float64(len(runes))
		entropy -= probability * math.Log2(probability)
	}
	lengthFactor := math.Min(1, float64(len(runes))/10)
	entropyFactor := math.Min(1, entropy/3.5)
	structureBonus := 0.0
	for _, char := range runes {
		if unicode.IsDigit(char) || char == '_' || char == '-' || char == '.' {
			structureBonus = .08
			break
		}
	}
	rarity := .35 + .3*lengthFactor + .27*entropyFactor + structureBonus
	if observedPlatforms > 1 {
		rarity -= math.Min(.2, float64(observedPlatforms-1)*.04)
	}
	return math.Max(.35, math.Min(1, rarity))
}

func commonNamePenalty(fullName string) float64 {
	tokens := strings.Fields(normalizeText(fullName))
	if len(tokens) == 0 {
		return 0
	}
	commonFirst := map[string]bool{"ana": true, "joao": true, "jose": true, "maria": true, "paulo": true, "pedro": true, "lucas": true, "carlos": true}
	commonLast := map[string]bool{"silva": true, "santos": true, "souza": true, "oliveira": true, "pereira": true, "costa": true, "rodrigues": true, "almeida": true}
	if len(tokens) <= 2 && commonFirst[tokens[0]] && commonLast[tokens[len(tokens)-1]] {
		return -12
	}
	if len(tokens) == 1 || (commonFirst[tokens[0]] && commonLast[tokens[len(tokens)-1]]) {
		return -6
	}
	return 0
}
