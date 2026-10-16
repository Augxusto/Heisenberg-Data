package orchestrator

import (
	"context"
	"fmt"
	"strings"
	"time"
	"unicode"

	"github.com/ovrride404/osint-orchestrator/internal/models"
)

// NormalizeCPF validates format and check digits without making any network
// request. It deliberately does not generate, enumerate or enrich CPFs.
func NormalizeCPF(value string) (string, error) {
	var digits strings.Builder
	for _, char := range strings.TrimSpace(value) {
		switch {
		case unicode.IsDigit(char) && char <= unicode.MaxASCII:
			digits.WriteRune(char)
		case char == '.' || char == '-':
		default:
			return "", fmt.Errorf("CPF deve conter apenas números, pontos e hífen")
		}
	}
	normalized := digits.String()
	if len(normalized) != 11 {
		return "", fmt.Errorf("CPF deve conter 11 dígitos")
	}
	if strings.Count(normalized, normalized[:1]) == len(normalized) {
		return "", fmt.Errorf("CPF inválido")
	}
	if cpfCheckDigit(normalized[:9], 10) != int(normalized[9]-'0') ||
		cpfCheckDigit(normalized[:10], 11) != int(normalized[10]-'0') {
		return "", fmt.Errorf("CPF com dígitos verificadores inválidos")
	}
	return normalized, nil
}

func cpfCheckDigit(base string, weight int) int {
	sum := 0
	for index := range base {
		sum += int(base[index]-'0') * (weight - index)
	}
	remainder := (sum * 10) % 11
	if remainder == 10 {
		return 0
	}
	return remainder
}

func MaskCPF(normalized string) string {
	if len(normalized) != 11 {
		return "***.***.***-**"
	}
	return "***.***.***-" + normalized[9:]
}

type CPFValidationCollector struct{}

func NewCPFValidationCollector() *CPFValidationCollector { return &CPFValidationCollector{} }
func (c *CPFValidationCollector) Name() string           { return "cpf_local_validation" }
func (c *CPFValidationCollector) Supports(targetType models.TargetType) bool {
	return targetType == models.TargetCPF
}

func (c *CPFValidationCollector) Collect(_ context.Context, target models.Target) models.ModuleResult {
	checkedAt := time.Now()
	value := target.SensitiveValue
	if value == "" {
		value = target.Value
	}
	normalized, err := NormalizeCPF(value)
	result := models.ModuleResult{Source: c.Name(), FetchedAt: checkedAt}
	if err != nil {
		result.Error = err.Error()
		return result
	}
	result.Data = models.CPFReport{
		Valid: true, MaskedCPF: MaskCPF(normalized), Source: c.Name(), CheckedAt: checkedAt,
		NetworkUse: false, Message: "CPF validado localmente pelos dígitos verificadores; nenhuma consulta externa foi realizada.",
	}
	return result
}
