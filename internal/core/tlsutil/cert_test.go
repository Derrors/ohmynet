package tlsutil

import "testing"

func TestValidatePublicCertificatePEM(t *testing.T) {
	if err := ValidatePublicCertificatePEM(""); err != nil {
		t.Fatalf("empty allowed, got: %v", err)
	}
	if err := ValidatePublicCertificatePEM("-----BEGIN CERTIFICATE-----\nTUlJQg==\n-----END CERTIFICATE-----"); err != nil {
		t.Fatalf("valid CERTIFICATE rejected: %v", err)
	}
	bad := []string{
		"-----BEGIN " + "PRIVATE KEY-----\nTUlJQg==\n-----END " + "PRIVATE KEY-----",
		"-----BEGIN " + "RSA PRIVATE KEY-----\nTUlJQg==\n-----END " + "RSA PRIVATE KEY-----",
		"-----BEGIN PUBLIC KEY-----\nTUlJQg==\n-----END PUBLIC KEY-----",
		"not a pem at all",
		"-----BEGIN CERTIFICATE-----\nTUlJQg==\n-----END CERTIFICATE-----\n-----BEGIN GARBAGE-----",
	}
	for _, s := range bad {
		if err := ValidatePublicCertificatePEM(s); err == nil {
			t.Fatalf("expected rejection for %q", s)
		}
	}
}
