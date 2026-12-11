package main

import (
	"encoding/json"
	"testing"
)

func metaWithGroup(t *testing.T, group string) cbomMeta {
	t.Helper()
	var m cbomMeta
	raw := `{"scan_id":"x","assets":[{"protocols":[{"version":"TLS 1.3","selected_group":"` + group + `"}]}]}`
	if err := json.Unmarshal([]byte(raw), &m); err != nil {
		t.Fatal(err)
	}
	return m
}

func TestVerdictFromMeta(t *testing.T) {
	tests := []struct {
		group, want string
	}{
		{"MLKEM512", "safe"},
		{"MLKEM768", "safe"},
		{"MLKEM1024", "safe"},
		{"X25519MLKEM768", "hybrid"},
		{"SecP256r1MLKEM768", "hybrid"},
		{"SecP384r1MLKEM1024", "hybrid"},
		{"X25519", "vuln"},
		{"secp256r1", "vuln"},
		{"", "vuln"},
		{"Unknown(0x1234)", "vuln"},
	}
	for _, tc := range tests {
		t.Run(tc.group, func(t *testing.T) {
			if got, _ := verdictFromMeta(metaWithGroup(t, tc.group)); got != tc.want {
				t.Errorf("verdict %q, want %q", got, tc.want)
			}
		})
	}

	if got, _ := verdictFromMeta(cbomMeta{}); got != "unknown" {
		t.Errorf("empty CBOM: verdict %q, want unknown", got)
	}
}

func TestVerdictToTier(t *testing.T) {
	tests := []struct {
		name                string
		verdict, tls, group string
		wantTier            string
		wantScore           int
	}{
		{"pure PQC on TLS 1.3", "safe", "TLS 1.3", "MLKEM768", "Elite-PQC", 950},
		{"hybrid PQC on TLS 1.3", "hybrid", "TLS 1.3", "X25519MLKEM768", "Standard", 700},
		{"classical on TLS 1.3", "vuln", "TLS 1.3", "X25519", "Legacy", 350},
		{"classical on TLS 1.2", "vuln", "TLS 1.2", "secp256r1", "Critical", 150},
		{"classical on TLS 1.0", "vuln", "TLS 1.0", "secp256r1", "Critical", 150},
		{"unknown verdict", "unknown", "", "", "Legacy", 300},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			tier, score := verdictToTier(tc.verdict, tc.tls, tc.group)
			if tier != tc.wantTier || score != tc.wantScore {
				t.Errorf("got (%s, %d), want (%s, %d)", tier, score, tc.wantTier, tc.wantScore)
			}
			if score < 0 || score > 1000 {
				t.Errorf("score %d outside 0-1000", score)
			}
		})
	}
}

func TestScoreTierBoundaries(t *testing.T) {
	tests := []struct {
		score int
		want  string
	}{
		{0, "Critical"}, {199, "Critical"},
		{200, "Legacy"}, {399, "Legacy"},
		{400, "Standard"}, {799, "Standard"},
		{800, "Elite-PQC"}, {1000, "Elite-PQC"},
	}
	for _, tc := range tests {
		if got := scoreTier(tc.score); got != tc.want {
			t.Errorf("scoreTier(%d) = %s, want %s", tc.score, got, tc.want)
		}
	}
}

// /posture shows verdictToTier's label and /cyber-rating shows scoreTier of
// the same score: they must agree for every verdict.
func TestPostureAndRatingTiersAgree(t *testing.T) {
	for _, verdict := range []string{"safe", "hybrid", "vuln", "unknown"} {
		for _, tls := range []string{"TLS 1.3", "TLS 1.2", "TLS 1.0"} {
			for _, group := range []string{"MLKEM768", "X25519MLKEM768", "X25519", ""} {
				tier, score := verdictToTier(verdict, tls, group)
				if rating := scoreTier(score); rating != tier {
					t.Errorf("verdictToTier(%s, %s, %s) = %s/%d but scoreTier(%d) = %s",
						verdict, tls, group, tier, score, score, rating)
				}
			}
		}
	}
}

func TestKeyBucket(t *testing.T) {
	tests := []struct {
		alg  string
		bits int
		want string
	}{
		{"RSA", 0, "RSA <1024"}, {"RSA", 1023, "RSA <1024"}, {"RSA", 1024, "RSA 1024"},
		{"RSA", 2048, "RSA 2048"}, {"RSA", 3072, "RSA 3072"}, {"RSA", 4095, "RSA 3072"},
		{"RSA", 4096, "RSA 4096"}, {"RSA", 8192, "RSA 4096"}, {"", 2048, "RSA 2048"},
		// EC keys are never bucketed against RSA sizes.
		{"ECDSA", 256, "ECDSA 256"}, {"ECDSA", 384, "ECDSA 384"}, {"Ed25519", 256, "Ed25519 256"},
	}
	for _, tc := range tests {
		if got := keyBucket(tc.alg, tc.bits); got != tc.want {
			t.Errorf("keyBucket(%q, %d) = %s, want %s", tc.alg, tc.bits, got, tc.want)
		}
	}
}

func TestValidateTarget(t *testing.T) {
	valid := []string{"example.com:443", "10.0.0.1:8443", "[2001:db8::1]:443", "a:1", "a:65535"}
	invalid := []string{"", "example.com", ":443", "example.com:", "example.com:0",
		"example.com:65536", "example.com:https", "-x:443", "--iface=eth0:443", "a b:443", "a/b:443"}
	for _, v := range valid {
		if err := validateTarget(v); err != nil {
			t.Errorf("validateTarget(%q) = %v, want ok", v, err)
		}
	}
	for _, v := range invalid {
		if err := validateTarget(v); err == nil {
			t.Errorf("validateTarget(%q) accepted, want error", v)
		}
	}
}
