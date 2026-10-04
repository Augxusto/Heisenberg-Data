package orchestrator

import (
	"fmt"
	"strings"
	"unicode"
)

var (
	cnpjFirstWeights  = [...]int{5, 4, 3, 2, 9, 8, 7, 6, 5, 4, 3, 2}
	cnpjSecondWeights = [...]int{6, 5, 4, 3, 2, 9, 8, 7, 6, 5, 4, 3, 2}
)

// NormalizeCNPJ aceita o formato numérico histórico e o formato alfanumérico
// adotado pela Receita Federal em 2026. Os dois últimos caracteres continuam
// obrigatoriamente numéricos e são validados pelo módulo 11 oficial.
func NormalizeCNPJ(value string) (string, error) {
	var builder strings.Builder
	for _, char := range strings.ToUpper(strings.TrimSpace(value)) {
		switch {
		case char >= '0' && char <= '9', char >= 'A' && char <= 'Z':
			builder.WriteRune(char)
		case char == '.', char == '/', char == '-', unicode.IsSpace(char):
			continue
		default:
			return "", fmt.Errorf("CNPJ contém caracteres inválidos")
		}
	}
	normalized := builder.String()
	if len(normalized) != 14 {
		return "", fmt.Errorf("CNPJ deve conter 12 caracteres de base e 2 dígitos verificadores")
	}
	for index, char := range normalized {
		if index < 12 {
			if !((char >= '0' && char <= '9') || (char >= 'A' && char <= 'Z')) {
				return "", fmt.Errorf("base do CNPJ inválida")
			}
		} else if char < '0' || char > '9' {
			return "", fmt.Errorf("dígitos verificadores do CNPJ devem ser numéricos")
		}
	}
	if allCNPJCharactersEqual(normalized[:12]) {
		return "", fmt.Errorf("CNPJ inválido")
	}

	first := cnpjCheckDigit(normalized[:12], cnpjFirstWeights[:])
	second := cnpjCheckDigit(normalized[:12]+string(rune('0'+first)), cnpjSecondWeights[:])
	if int(normalized[12]-'0') != first || int(normalized[13]-'0') != second {
		return "", fmt.Errorf("dígitos verificadores do CNPJ são inválidos")
	}
	return normalized, nil
}

func FormatCNPJ(normalized string) string {
	if len(normalized) != 14 {
		return normalized
	}
	return normalized[:2] + "." + normalized[2:5] + "." + normalized[5:8] + "/" + normalized[8:12] + "-" + normalized[12:]
}

func cnpjCheckDigit(base string, weights []int) int {
	sum := 0
	for index, char := range base {
		sum += (int(char) - int('0')) * weights[index]
	}
	remainder := sum % 11
	if remainder == 0 || remainder == 1 {
		return 0
	}
	return 11 - remainder
}

func allCNPJCharactersEqual(base string) bool {
	for index := 1; index < len(base); index++ {
		if base[index] != base[0] {
			return false
		}
	}
	return true
}
