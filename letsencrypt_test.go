package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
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
