package orchestrator

import (
	"testing"

	"github.com/ovrride404/osint-orchestrator/internal/models"
)

func TestDeduplicateClassifiesFindingStates(t *testing.T) {
	findings := deduplicate([]models.Finding{
		{Type: "username_candidate", Value: "person", Sources: []string{"email_analysis"}, Confidence: .25},
		{Type: "legal_name", Value: "Example SA", Sources: []string{"brasilapi_cnpj"}, Confidence: 1},
		{Type: "subdomain", Value: "portal.example.com", Sources: []string{"crtsh"}, Confidence: .8},
		{Type: "subdomain", Value: "portal.example.com", Sources: []string{"certspotter"}, Confidence: 1},
		{Type: "raw", Value: "https://example.com", Sources: []string{"web"}, Confidence: .5},
		{Type: "domain", Value: "project.vercel.app", Sources: []string{"dns_domain"}, Confidence: .65},
		{Type: "cname", Value: "cname.vercel-dns.com", Sources: []string{"dns_domain"}, Confidence: .6},
	})

	states := make(map[string]models.EvidenceState)
	for _, finding := range findings {
		states[finding.Type+":"+finding.Value] = finding.State
	}
	if states["username_candidate:person"] != models.EvidenceDerived {
		t.Fatalf("username = %q", states["username_candidate:person"])
	}
	if states["legal_name:Example SA"] != models.EvidenceVerified {
		t.Fatalf("razão social = %q", states["legal_name:Example SA"])
	}
	if states["subdomain:portal.example.com"] != models.EvidenceCorroborated {
		t.Fatalf("subdomínio = %q", states["subdomain:portal.example.com"])
	}
	if states["raw:https://example.com"] != models.EvidenceObserved {
		t.Fatalf("observação = %q", states["raw:https://example.com"])
	}
	if states["domain:project.vercel.app"] != models.EvidenceObserved {
		t.Fatalf("domínio DNS = %q", states["domain:project.vercel.app"])
	}
	if states["cname:cname.vercel-dns.com"] != models.EvidenceDerived {
		t.Fatalf("CNAME = %q", states["cname:cname.vercel-dns.com"])
	}
}

func TestCorroboratedFindingKeepsHighestConfidenceAndUniqueSources(t *testing.T) {
	findings := deduplicate([]models.Finding{
		{Type: "profile_url", Value: "https://example.com/p", Sources: []string{"source-a"}, Confidence: .6},
		{Type: "profile_url", Value: "https://example.com/p", Sources: []string{"source-a", "source-b"}, Confidence: .9},
	})
	if len(findings) != 1 || findings[0].Confidence != .9 || len(findings[0].Sources) != 2 || findings[0].State != models.EvidenceCorroborated {
		t.Fatalf("achado mesclado = %+v", findings)
	}
}

func TestEmailProfileUsesDifferentAssociationScores(t *testing.T) {
	findings := deduplicate(normalize([]models.ModuleResult{{
		Source: "github_email",
		Data: []models.EmailProfile{{
			DisplayName: "Person Example", ProfileURL: "https://github.com/person",
			EmailAccountScore: 0.98, AccountPersonScore: 0.55,
		}},
	}}))
	scores := make(map[string]float64)
	for _, finding := range findings {
		scores[finding.Type] = finding.Confidence
	}
	if scores["profile_url"] != 0.98 || scores["public_name"] != 0.55 {
		t.Fatalf("scores = %+v", scores)
	}
}
