package orchestrator

import "testing"

func TestNormalizeCNPJAcceptsNumericAndAlphanumericFormats(t *testing.T) {
	tests := map[string]string{
		"19.131.243/0001-97": "19131243000197",
		"12.ABC.345/01DE-35": "12ABC34501DE35",
		"00.000.000/E08G-12": "00000000E08G12",
	}
	for input, expected := range tests {
		got, err := NormalizeCNPJ(input)
		if err != nil || got != expected {
			t.Errorf("NormalizeCNPJ(%q) = %q, %v; esperado %q", input, got, err, expected)
		}
	}
}

func TestNormalizeCNPJRejectsInvalidValues(t *testing.T) {
	for _, input := range []string{
		"19.131.243/0001-98",
		"12.ABC.345/01DE-34",
		"00.000.000/0000-00",
		"12.ABC.345/01DE-AA",
		"12_ABC_345_01DE_35",
	} {
		if _, err := NormalizeCNPJ(input); err == nil {
			t.Errorf("NormalizeCNPJ(%q) deveria falhar", input)
		}
	}
}

func TestFormatCNPJSupportsAlphanumericBase(t *testing.T) {
	if got := FormatCNPJ("12ABC34501DE35"); got != "12.ABC.345/01DE-35" {
		t.Fatalf("formato = %q", got)
	}
}
