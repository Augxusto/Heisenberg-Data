package orchestrator

import (
	"encoding/json"
	"os"
	"testing"

	"github.com/ovrride404/osint-orchestrator/internal/models"
)

type scoringReferenceCase struct {
	Name         string              `json:"name"`
	Target       models.PersonTarget `json:"target"`
	Evidence     []models.Evidence   `json:"evidence"`
	MinimumScore float64             `json:"minimum_score"`
	MaximumScore float64             `json:"maximum_score"`
	Assessment   string              `json:"assessment"`
}

func TestPersonScoreReferenceDataset(t *testing.T) {
	content, err := os.ReadFile("testdata/scoring_reference.json")
	if err != nil {
		t.Fatal(err)
	}
	var cases []scoringReferenceCase
	if err := json.Unmarshal(content, &cases); err != nil {
		t.Fatal(err)
	}
	if len(cases) < 3 {
		t.Fatalf("reference dataset is too small: %d", len(cases))
	}
	for _, testCase := range cases {
		t.Run(testCase.Name, func(t *testing.T) {
			candidates := ResolvePeople(testCase.Target, testCase.Evidence)
			if len(candidates) == 0 {
				t.Fatal("expected at least one candidate")
			}
			candidate := candidates[0]
			if candidate.Score < testCase.MinimumScore || candidate.Score > testCase.MaximumScore {
				t.Fatalf("score %.2f outside [%.2f, %.2f]: %+v", candidate.Score, testCase.MinimumScore, testCase.MaximumScore, candidate.ScoreReasons)
			}
			if candidate.Assessment != testCase.Assessment {
				t.Fatalf("assessment = %q, want %q", candidate.Assessment, testCase.Assessment)
			}
			if candidate.ScoreVersion != personScoreVersion || len(candidate.ScoreReasons) == 0 {
				t.Fatalf("score is not auditable: %+v", candidate)
			}
		})
	}
}

func TestUsernameRarityRewardsDistinctiveValues(t *testing.T) {
	common := usernameRarity("maria", 8)
	distinctive := usernameRarity("m4r1a-dev_928", 1)
	if distinctive <= common {
		t.Fatalf("distinctive username %.2f should outrank common username %.2f", distinctive, common)
	}
}
