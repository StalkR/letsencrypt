package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func makeTestCertPEM(t *testing.T, cn string, dnsNames []string, isCA bool, notBefore, notAfter time.Time) []byte {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: cn},
		DNSNames:              dnsNames,
		NotBefore:             notBefore,
		NotAfter:              notAfter,
		BasicConstraintsValid: true,
		IsCA:                  isCA,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("create certificate: %v", err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

func TestParseCertificates(t *testing.T) {
	now := time.Now().Truncate(time.Second)
	leaf := makeTestCertPEM(t, "example.com", []string{"example.com"}, false, now, now.Add(90*24*time.Hour))
	ca := makeTestCertPEM(t, "Test CA", nil, true, now, now.Add(365*24*time.Hour))

	tests := []struct {
		name    string
		input   []byte
		wantLen int
		wantErr bool
	}{
		{
			name:    "single cert",
			input:   leaf,
			wantLen: 1,
		},
		{
			name:    "chain with trailing whitespace",
			input:   append(append(append([]byte("\n  "), leaf...), '\n'), append(ca, []byte("\n\n  \t\n")...)...),
			wantLen: 2,
		},
		{
			name:    "empty input",
			input:   []byte("   \n\t "),
			wantErr: true,
		},
		{
			name:    "invalid PEM",
			input:   []byte("not a certificate"),
			wantErr: true,
		},
		{
			name:    "trailing garbage after valid cert",
			input:   append(append([]byte{}, leaf...), []byte("garbage")...),
			wantErr: true,
		},
		{
			name:    "unexpected PEM block type",
			input:   pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: []byte("dummy")}),
			wantErr: true,
		},
		{
			name:    "invalid DER inside CERTIFICATE block",
			input:   pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: []byte("bad-der")}),
			wantErr: true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			certs, err := parseCertificates(tc.input)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("expected error, got %d certs", len(certs))
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if len(certs) != tc.wantLen {
				t.Fatalf("got %d certs, want %d", len(certs), tc.wantLen)
			}
		})
	}
}

func TestFindCert(t *testing.T) {
	now := time.Now().Truncate(time.Second)
	ca, err := parseCertificates(makeTestCertPEM(t, "Test CA", []string{"example.com"}, true, now, now.Add(365*24*time.Hour)))
	if err != nil {
		t.Fatalf("parse ca: %v", err)
	}
	leafWithCN, err := parseCertificates(makeTestCertPEM(t, "example.com", []string{"example.com"}, false, now, now.Add(90*24*time.Hour)))
	if err != nil {
		t.Fatalf("parse leafWithCN: %v", err)
	}
	leafNoCN, err := parseCertificates(makeTestCertPEM(t, "", []string{"nocn.example.com"}, false, now, now.Add(45*24*time.Hour)))
	if err != nil {
		t.Fatalf("parse leafNoCN: %v", err)
	}

	chain := []*x509.Certificate{ca[0], leafWithCN[0], leafNoCN[0]}

	if got := findCert(chain, "example.com"); got != leafWithCN[0] {
		t.Errorf("findCert(example.com) = %v, want leafWithCN (not CA)", got)
	}
	if got := findCert(chain, "EXAMPLE.COM"); got != leafWithCN[0] {
		t.Errorf("findCert(EXAMPLE.COM) = %v, want case-insensitive match", got)
	}
	if got := findCert(chain, "nocn.example.com"); got != leafNoCN[0] {
		t.Errorf("findCert(nocn.example.com) = %v, want CN-less leaf match", got)
	}
	if got := findCert(chain, "other.example.com"); got != nil {
		t.Errorf("findCert(other.example.com) = %v, want nil", got)
	}
}

func TestNeedsRenewal(t *testing.T) {
	now := time.Now()
	day := 24 * time.Hour

	tests := []struct {
		name      string
		lifetime  time.Duration
		elapsed   time.Duration
		wantRenew bool
	}{
		{"90d fresh", 90 * day, 59 * day, false},
		{"90d at 1/3 remaining", 90 * day, 60 * day, true},
		{"64d fresh", 64 * day, 40 * day, false},
		{"64d due", 64 * day, 43 * day, true},
		{"45d fresh", 45 * day, 29 * day, false},
		{"45d due", 45 * day, 30 * day, true},
		{"6d shortlived fresh", 6 * day, 3 * day, false},
		{"6d shortlived due", 6 * day, 4 * day, true},
		{"already expired", 90 * day, 95 * day, true},
		{"zero lifetime", 0, 0, true},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			notBefore := now.Add(-tc.elapsed)
			cert := &x509.Certificate{
				NotBefore: notBefore,
				NotAfter:  notBefore.Add(tc.lifetime),
			}
			if got := needsRenewal(cert); got != tc.wantRenew {
				t.Errorf("needsRenewal() = %v, want %v", got, tc.wantRenew)
			}
		})
	}
}

func TestLoadOrCreateAccountKey(t *testing.T) {
	path := filepath.Join(t.TempDir(), "account.key")

	k1, err := loadOrCreateAccountKey(path)
	if err != nil {
		t.Fatalf("create account key: %v", err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("stat account key: %v", err)
	}
	if perm := info.Mode().Perm(); perm != 0600 {
		t.Errorf("account key mode = %04o, want 0600", perm)
	}

	k2, err := loadOrCreateAccountKey(path)
	if err != nil {
		t.Fatalf("reload account key: %v", err)
	}
	if !k1.Equal(k2) {
		t.Fatalf("reloaded account key does not match created key")
	}

	badPath := filepath.Join(t.TempDir(), "bad.key")
	if err := os.WriteFile(badPath, []byte("not pem"), 0600); err != nil {
		t.Fatalf("write bad key: %v", err)
	}
	if _, err := loadOrCreateAccountKey(badPath); err == nil {
		t.Fatalf("expected error on invalid PEM key")
	}
}

func TestWriteFileAtomic(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "example.com.key")

	if err := writeFileAtomic(path, []byte("first"), 0640); err != nil {
		t.Fatalf("first write: %v", err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("stat: %v", err)
	}
	if perm := info.Mode().Perm(); perm != 0640 {
		t.Errorf("mode = %04o, want 0640", perm)
	}
	if err := writeFileAtomic(path, []byte("second"), 0600); err != nil {
		t.Fatalf("overwrite: %v", err)
	}
	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	if string(got) != "second" {
		t.Errorf("content = %q, want %q", got, "second")
	}
	info, err = os.Stat(path)
	if err != nil {
		t.Fatalf("stat after overwrite: %v", err)
	}
	if perm := info.Mode().Perm(); perm != 0600 {
		t.Errorf("mode after overwrite = %04o, want 0600", perm)
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("readdir: %v", err)
	}
	if len(entries) != 1 {
		t.Errorf("expected 1 file in dir, got %d", len(entries))
	}
}

func TestValidDomain(t *testing.T) {
	valid := []string{"example.com", "a.b", "sub-1.example.co.uk", "xn--bcher-kva.example"}
	for _, d := range valid {
		if !validDomain(d) {
			t.Errorf("validDomain(%q) = false, want true", d)
		}
	}
	invalid := []string{
		"", ".", "..", "localhost", "../etc/passwd", "a/b", `a\b`, "a..b",
		".example.com", "example.com.", "-bad.com", "bad-.com", "foo bar",
		"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.com", // 64-char label
	}
	for _, d := range invalid {
		if validDomain(d) {
			t.Errorf("validDomain(%q) = true, want false", d)
		}
	}
}

func TestValidToken(t *testing.T) {
	valid := []string{"abc123", "A-Z_09-token"}
	for _, tok := range valid {
		if !tokenRE.MatchString(tok) {
			t.Errorf("tokenRE.MatchString(%q) = false, want true", tok)
		}
	}
	invalid := []string{"", "..", "../escape", "a/b", `a\b`, "has.dot", "has space"}
	for _, tok := range invalid {
		if tokenRE.MatchString(tok) {
			t.Errorf("tokenRE.MatchString(%q) = true, want false", tok)
		}
	}
}

func TestManageKeyAndDomainChecks(t *testing.T) {
	dir := t.TempDir()
	origCertDir, origACMEURL := *certDir, *acmeURL
	*certDir = dir
	*acmeURL = "http://127.0.0.1:1/directory"
	t.Cleanup(func() {
		*certDir = origCertDir
		*acmeURL = origACMEURL
	})

	session := &acmeSession{}

	if err := session.manage(context.Background(), "../bad"); err == nil {
		t.Fatalf("expected error for invalid domain")
	}

	now := time.Now().Truncate(time.Second)
	certPEM := makeTestCertPEM(t, "example.com", []string{"example.com"}, false, now, now.Add(90*24*time.Hour))
	if err := os.WriteFile(filepath.Join(dir, "example.com.crt"), certPEM, 0644); err != nil {
		t.Fatalf("write cert: %v", err)
	}
	// Missing .key should trigger creation (which fails cleanly against closed local port).
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := session.manage(ctx, "example.com"); err == nil {
		t.Fatalf("expected renewal attempt when .key is missing")
	}

	// With both valid .crt and .key present, manage should be a no-op.
	if err := os.WriteFile(filepath.Join(dir, "example.com.key"), []byte("dummy"), 0640); err != nil {
		t.Fatalf("write key: %v", err)
	}
	if err := session.manage(context.Background(), "example.com"); err != nil {
		t.Fatalf("expected no-op when cert and key exist, got: %v", err)
	}
}
