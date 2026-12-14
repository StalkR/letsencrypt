package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

func makeTestCertKeyPEM(t *testing.T, cn string, dnsNames []string, isCA bool, notBefore, notAfter time.Time) (certPEM, keyPEM []byte) {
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
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatalf("marshal key: %v", err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})
}

func makeTestCertPEM(t *testing.T, cn string, dnsNames []string, isCA bool, notBefore, notAfter time.Time) []byte {
	t.Helper()
	certPEM, _ := makeTestCertKeyPEM(t, cn, dnsNames, isCA, notBefore, notAfter)
	return certPEM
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

func TestWriteFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "example.com.key")

	if err := writeFile(path, []byte("first"), 0640); err != nil {
		t.Fatalf("first write: %v", err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("stat: %v", err)
	}
	if perm := info.Mode().Perm(); perm != 0640 {
		t.Errorf("mode = %04o, want 0640", perm)
	}
	if err := writeFile(path, []byte("second"), 0600); err != nil {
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

func TestParseDomains(t *testing.T) {
	got := parseDomains(" b.example.com , A.EXAMPLE.COM, , b.example.com,a.example.com ")
	want := []string{"a.example.com", "b.example.com"}
	if !slices.Equal(got, want) {
		t.Errorf("parseDomains() = %v, want %v", got, want)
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

	for _, bad := range []string{"../bad", "account", "ACCOUNT"} {
		if err := session.manage(context.Background(), bad); err == nil {
			t.Fatalf("expected error for invalid domain %q", bad)
		}
	}

	now := time.Now().Truncate(time.Second)
	certPEM, keyPEM := makeTestCertKeyPEM(t, "example.com", []string{"example.com"}, false, now, now.Add(90*24*time.Hour))
	_, otherKeyPEM := makeTestCertKeyPEM(t, "other.com", []string{"other.com"}, false, now, now.Add(90*24*time.Hour))
	if err := os.WriteFile(filepath.Join(dir, "example.com.crt"), certPEM, 0644); err != nil {
		t.Fatalf("write cert: %v", err)
	}
	// Missing .key should trigger issuance (which fails cleanly with canceled ctx).
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := session.manage(ctx, "example.com"); err == nil {
		t.Fatalf("expected renewal attempt when .key is missing")
	}

	// Mismatched or corrupt .key should return an error instead of saying nothing to do.
	if err := os.WriteFile(filepath.Join(dir, "example.com.key"), []byte("dummy"), 0640); err != nil {
		t.Fatalf("write corrupt key: %v", err)
	}
	if err := session.manage(context.Background(), "example.com"); err == nil {
		t.Fatalf("expected error for corrupt .key")
	}
	if err := os.WriteFile(filepath.Join(dir, "example.com.key"), otherKeyPEM, 0640); err != nil {
		t.Fatalf("write mismatched key: %v", err)
	}
	if err := session.manage(context.Background(), "example.com"); err == nil {
		t.Fatalf("expected error for mismatched .key")
	}

	// With matching valid .crt and .key present, manage should be a no-op.
	if err := os.WriteFile(filepath.Join(dir, "example.com.key"), keyPEM, 0640); err != nil {
		t.Fatalf("write matching key: %v", err)
	}
	if err := session.manage(context.Background(), "example.com"); err != nil {
		t.Fatalf("expected no-op when cert and key match, got: %v", err)
	}
}

type mockACMEServer struct {
	acmeDir   string
	caCert    *x509.Certificate
	caCertPEM []byte
	caKey     *ecdsa.PrivateKey
	server    *httptest.Server

	mu              sync.Mutex
	registered      bool
	authzStatusInit string
	orders          int
	lastProfile     string
	authzStatus     string
	orderStatus     string
	issuedChainPEM  []byte
	challengeSeen   string
}

func newMockACMEServer(t *testing.T, acmeDir string) *mockACMEServer {
	t.Helper()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate CA key: %v", err)
	}
	now := time.Now().Truncate(time.Second)
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "Mock ACME CA"},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(365 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatalf("create CA cert: %v", err)
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatalf("parse CA cert: %v", err)
	}

	m := &mockACMEServer{
		acmeDir:         acmeDir,
		caCert:          caCert,
		caCertPEM:       pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER}),
		caKey:           caKey,
		authzStatusInit: "pending",
	}
	m.server = httptest.NewServer(http.HandlerFunc(m.handle))
	t.Cleanup(m.server.Close)
	return m
}

func decodeJWSPayload(r *http.Request, dst any) error {
	var jws struct {
		Payload string `json:"payload"`
	}
	if err := json.NewDecoder(r.Body).Decode(&jws); err != nil {
		return err
	}
	if jws.Payload == "" || dst == nil {
		return nil
	}
	raw, err := base64.RawURLEncoding.DecodeString(jws.Payload)
	if err != nil {
		return err
	}
	return json.Unmarshal(raw, dst)
}

func (m *mockACMEServer) handle(w http.ResponseWriter, r *http.Request) {
	base := m.server.URL
	w.Header().Set("Replay-Nonce", "mock-nonce")

	switch r.URL.Path {
	case "/directory":
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"newNonce":   base + "/new-nonce",
			"newAccount": base + "/new-acct",
			"newOrder":   base + "/new-order",
			"meta": map[string]any{
				"profiles": map[string]string{
					"classic":   "https://example.invalid/profiles/classic",
					"tlsserver": "https://example.invalid/profiles/tlsserver",
				},
			},
		})
	case "/new-nonce":
		w.WriteHeader(http.StatusOK)
	case "/new-acct":
		m.mu.Lock()
		status := http.StatusCreated
		if m.registered {
			status = http.StatusOK
		}
		m.registered = true
		m.mu.Unlock()
		w.Header().Set("Location", base+"/acct/1")
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_ = json.NewEncoder(w).Encode(map[string]any{"status": "valid"})
	case "/new-order":
		var req struct {
			Identifiers []struct {
				Type  string `json:"type"`
				Value string `json:"value"`
			} `json:"identifiers"`
			Profile string `json:"profile"`
		}
		if err := decodeJWSPayload(r, &req); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		m.mu.Lock()
		m.orders++
		m.lastProfile = req.Profile
		m.authzStatus = m.authzStatusInit
		m.orderStatus = "pending"
		m.mu.Unlock()
		w.Header().Set("Location", base+"/order/1")
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"status":         "pending",
			"identifiers":    req.Identifiers,
			"authorizations": []string{base + "/authz/1"},
			"finalize":       base + "/order/1/finalize",
			"profile":        req.Profile,
		})
	case "/authz/1":
		m.mu.Lock()
		st := m.authzStatus
		m.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"status": st,
			"challenges": []map[string]any{{
				"type":   "http-01",
				"url":    base + "/chall/1",
				"token":  "mock-token-123",
				"status": st,
			}},
		})
	case "/chall/1":
		data, err := os.ReadFile(filepath.Join(m.acmeDir, "mock-token-123"))
		if err != nil {
			http.Error(w, fmt.Sprintf("challenge file missing: %v", err), http.StatusBadRequest)
			return
		}
		m.mu.Lock()
		m.challengeSeen = string(data)
		m.authzStatus = "valid"
		m.orderStatus = "ready"
		m.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"type":   "http-01",
			"url":    base + "/chall/1",
			"token":  "mock-token-123",
			"status": "valid",
		})
	case "/order/1":
		m.mu.Lock()
		st := m.orderStatus
		m.mu.Unlock()
		resp := map[string]any{
			"status":   st,
			"finalize": base + "/order/1/finalize",
		}
		if st == "valid" {
			resp["certificate"] = base + "/cert/1"
		}
		w.Header().Set("Location", base+"/order/1")
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(resp)
	case "/order/1/finalize":
		var req struct {
			CSR string `json:"csr"`
		}
		if err := decodeJWSPayload(r, &req); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		csrDER, err := base64.RawURLEncoding.DecodeString(req.CSR)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		csr, err := x509.ParseCertificateRequest(csrDER)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		now := time.Now().Truncate(time.Second)
		leafTmpl := &x509.Certificate{
			SerialNumber: big.NewInt(2),
			Subject:      csr.Subject,
			DNSNames:     csr.DNSNames,
			NotBefore:    now.Add(-time.Minute),
			NotAfter:     now.Add(90 * 24 * time.Hour),
			KeyUsage:     x509.KeyUsageDigitalSignature,
			ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		}
		leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, m.caCert, csr.PublicKey, m.caKey)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		chain := append(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leafDER}), m.caCertPEM...)
		m.mu.Lock()
		m.issuedChainPEM = chain
		m.orderStatus = "valid"
		m.mu.Unlock()
		w.Header().Set("Location", base+"/order/1")
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"status":      "valid",
			"finalize":    base + "/order/1/finalize",
			"certificate": base + "/cert/1",
		})
	case "/cert/1":
		m.mu.Lock()
		chain := m.issuedChainPEM
		m.mu.Unlock()
		w.Header().Set("Content-Type", "application/pem-certificate-chain")
		_, _ = w.Write(chain)
	default:
		http.NotFound(w, r)
	}
}

func TestEndToEndMockACME(t *testing.T) {
	cDir := t.TempDir()
	aDir := t.TempDir()
	mock := newMockACMEServer(t, aDir)

	origCertDir, origACMEDir, origACMEURL, origProfile := *certDir, *acmeDir, *acmeURL, *profile
	*certDir = cDir
	*acmeDir = aDir
	*acmeURL = mock.server.URL + "/directory"
	*profile = "tlsserver"
	t.Cleanup(func() {
		*certDir = origCertDir
		*acmeDir = origACMEDir
		*acmeURL = origACMEURL
		*profile = origProfile
	})

	ctx := context.Background()
	session := &acmeSession{}

	// 1. Initial issuance creates account.key, .key, .crt, verifies HTTP-01 challenge and cleans it up.
	if err := session.manage(ctx, "example.com"); err != nil {
		t.Fatalf("initial manage: %v", err)
	}
	if !strings.HasPrefix(mock.challengeSeen, "mock-token-123.") {
		t.Errorf("challenge response = %q, want prefix mock-token-123.", mock.challengeSeen)
	}
	if mock.lastProfile != "tlsserver" {
		t.Errorf("order profile = %q, want tlsserver", mock.lastProfile)
	}
	if _, err := os.Stat(filepath.Join(aDir, "mock-token-123")); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("expected challenge file to be removed, stat err = %v", err)
	}
	certPEM, err := os.ReadFile(filepath.Join(cDir, "example.com.crt"))
	if err != nil {
		t.Fatalf("read issued cert: %v", err)
	}
	keyPEM, err := os.ReadFile(filepath.Join(cDir, "example.com.key"))
	if err != nil {
		t.Fatalf("read issued key: %v", err)
	}
	if _, err := tls.X509KeyPair(certPEM, keyPEM); err != nil {
		t.Fatalf("issued cert/key do not match: %v", err)
	}
	certs, err := parseCertificates(certPEM)
	if err != nil || len(certs) != 2 || findCert(certs, "example.com") == nil {
		t.Fatalf("unexpected issued chain: len=%d err=%v", len(certs), err)
	}

	// 2. Second run on fresh cert is a no-op (no new order).
	if err := session.manage(ctx, "example.com"); err != nil {
		t.Fatalf("second manage: %v", err)
	}
	if mock.orders != 1 {
		t.Fatalf("orders = %d, want 1", mock.orders)
	}

	// 3. Expiring cert triggers renewal on a fresh session (reusing account.key via ErrAccountAlreadyExists).
	now := time.Now().Truncate(time.Second)
	expCert, expKey := makeTestCertKeyPEM(t, "example.com", []string{"example.com"}, false, now.Add(-80*24*time.Hour), now.Add(10*24*time.Hour))
	if err := os.WriteFile(filepath.Join(cDir, "example.com.crt"), expCert, 0644); err != nil {
		t.Fatalf("write expiring cert: %v", err)
	}
	if err := os.WriteFile(filepath.Join(cDir, "example.com.key"), expKey, 0640); err != nil {
		t.Fatalf("write expiring key: %v", err)
	}
	if err := (&acmeSession{}).manage(ctx, "example.com"); err != nil {
		t.Fatalf("renewal manage: %v", err)
	}
	if mock.orders != 2 {
		t.Fatalf("orders after renewal = %d, want 2", mock.orders)
	}

	// 4. Non-valid/non-pending authorization status fails fast.
	mock.mu.Lock()
	mock.authzStatusInit = "invalid"
	mock.mu.Unlock()
	if err := (&acmeSession{}).manage(ctx, "fail.example.com"); err == nil {
		t.Fatalf("expected error on invalid authorization status")
	}
}
