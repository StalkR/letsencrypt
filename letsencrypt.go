/*
Binary letsencrypt manages Let's Encrypt certificates.

Given:
- a list of domains
- a directory where to put the http-01 acme challenges for those domains
- a directory where to save the certificates and keys

It handles everything from creation to update before it expires.
Call it with cron regularly (e.g. daily) and you are all set.

An account key is stored as account.key in the certificates directory (created if missing).
*/
package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/crypto/acme"
)

var (
	domains = flag.String("domains", "", "List of domains to manage.")
	certDir = flag.String("cert_dir", "", "Certificates and keys directory.")
	acmeDir = flag.String("acme_dir", "", "ACME challenge directory.")
	acmeURL = flag.String("acme_url", acme.LetsEncryptURL, "ACME directory URL.")
)

const (
	httpTimeout = 30 * time.Second
	userAgent   = "github.com/StalkR/letsencrypt"
)

func main() {
	flag.Parse()
	if *domains == "" || *certDir == "" || *acmeDir == "" {
		flag.Usage()
		os.Exit(1)
	}
	ctx := context.Background()
	session := &acmeSession{}

	failed := false
	for _, domain := range strings.Split(*domains, ",") {
		domain = strings.TrimSpace(domain)
		if domain == "" {
			continue
		}
		if err := session.manage(ctx, domain); err != nil {
			log.Print(err)
			failed = true
		}
	}
	if failed {
		os.Exit(1)
	}
}

// acmeSession lazily initializes and reuses a single ACME client per run.
type acmeSession struct {
	client *acme.Client
}

func (s *acmeSession) getClient(ctx context.Context) (*acme.Client, error) {
	if s.client != nil {
		return s.client, nil
	}
	accountKey, err := loadOrCreateAccountKey(filepath.Join(*certDir, "account.key"))
	if err != nil {
		return nil, err
	}
	client := &acme.Client{
		Key:          accountKey,
		DirectoryURL: *acmeURL,
		UserAgent:    userAgent,
		HTTPClient:   &http.Client{Timeout: httpTimeout},
	}
	if _, err := client.Register(ctx, &acme.Account{}, acme.AcceptTOS); err != nil && !errors.Is(err, acme.ErrAccountAlreadyExists) {
		return nil, fmt.Errorf("register: %w", err)
	}
	s.client = client
	return client, nil
}

// loadOrCreateAccountKey loads the ACME account key from path, or creates and
// saves a new P-384 key there if it does not exist.
func loadOrCreateAccountKey(path string) (*ecdsa.PrivateKey, error) {
	keyPEM, err := os.ReadFile(path)
	if err == nil {
		block, _ := pem.Decode(keyPEM)
		if block == nil {
			return nil, fmt.Errorf("failed to parse account key PEM")
		}
		key, err := x509.ParsePKCS8PrivateKey(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("parse account key: %w", err)
		}
		ecKey, ok := key.(*ecdsa.PrivateKey)
		if !ok {
			return nil, fmt.Errorf("account key is not ECDSA")
		}
		return ecKey, nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("read account key: %w", err)
	}
	accountKey, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("generate account key: %w", err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(accountKey)
	if err != nil {
		return nil, fmt.Errorf("marshal account key: %w", err)
	}
	keyPEM = pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
	if err := writeFileAtomic(path, keyPEM, 0600); err != nil {
		return nil, fmt.Errorf("write account key: %w", err)
	}
	log.Printf("[+] created account key %v", path)
	return accountKey, nil
}

// manage creates and updates certificates for a domain as needed.
func (s *acmeSession) manage(ctx context.Context, domain string) error {
	if !validDomain(domain) {
		return fmt.Errorf("invalid domain %q", domain)
	}
	certFile := filepath.Join(*certDir, domain+".crt")
	certPEM, err := os.ReadFile(certFile)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			log.Printf("[+] %v: no cert, creating", domain)
			return s.create(ctx, domain)
		}
		return fmt.Errorf("could not read cert for %v: %w", domain, err)
	}
	certs, err := parseCertificates(certPEM)
	if err != nil {
		return err
	}
	cert := findCert(certs, domain)
	if cert == nil {
		return fmt.Errorf("cert for %v not found in chain", domain)
	}
	keyFile := filepath.Join(*certDir, domain+".key")
	if _, err := os.Stat(keyFile); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			log.Printf("[+] %v: no key, creating", domain)
			return s.create(ctx, domain)
		}
		return fmt.Errorf("could not stat key for %v: %w", domain, err)
	}
	if !needsRenewal(cert) {
		log.Printf("[*] %v: expires %v, nothing to do", domain, cert.NotAfter)
		return nil
	}
	log.Printf("[+] %v: expires %v, updating", domain, cert.NotAfter)
	return s.create(ctx, domain)
}

// validDomain reports whether domain is a safe ASCII/Punycode hostname for file paths.
func validDomain(domain string) bool {
	if len(domain) == 0 || len(domain) > 253 {
		return false
	}
	if strings.HasPrefix(domain, ".") || strings.HasSuffix(domain, ".") || strings.Contains(domain, "..") {
		return false
	}
	for i := 0; i < len(domain); i++ {
		c := domain[i]
		isAlpha := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
		isDigit := c >= '0' && c <= '9'
		if !isAlpha && !isDigit && c != '-' && c != '.' {
			return false
		}
	}
	return true
}

// validToken reports whether token contains only RFC 8555 base64url characters.
func validToken(token string) bool {
	if len(token) == 0 {
		return false
	}
	for i := 0; i < len(token); i++ {
		c := token[i]
		isAlpha := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
		isDigit := c >= '0' && c <= '9'
		if !isAlpha && !isDigit && c != '-' && c != '_' {
			return false
		}
	}
	return true
}

// writeFileAtomic writes data to path atomically via a temporary file in the same directory.
func writeFileAtomic(path string, data []byte, perm os.FileMode) error {
	f, err := os.CreateTemp(filepath.Dir(path), ".tmp-*")
	if err != nil {
		return err
	}
	tmpName := f.Name()
	defer os.Remove(tmpName)
	if _, err := f.Write(data); err != nil {
		f.Close()
		return err
	}
	if err := f.Chmod(perm); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return os.Rename(tmpName, path)
}

// findCert returns the leaf certificate in certs matching domain.
func findCert(certs []*x509.Certificate, domain string) *x509.Certificate {
	for _, c := range certs {
		if !c.IsCA && c.VerifyHostname(domain) == nil {
			return c
		}
	}
	return nil
}

// needsRenewal reports whether cert should be renewed.
// Certificates are renewed when at most 1/3 of their lifetime remains
// (e.g. 30 days for 90-day certs, ~21 days for 64-day, 15 days for 45-day).
func needsRenewal(cert *x509.Certificate) bool {
	lifetime := cert.NotAfter.Sub(cert.NotBefore)
	if lifetime <= 0 {
		return true
	}
	return time.Until(cert.NotAfter) <= lifetime/3
}

// parseCertificates parses PEM certificates.
func parseCertificates(certPEM []byte) ([]*x509.Certificate, error) {
	var certificates []*x509.Certificate
	certPEM = bytes.TrimSpace(certPEM)
	for len(certPEM) > 0 {
		block, rest := pem.Decode(certPEM)
		if block == nil {
			return nil, fmt.Errorf("failed to parse certificate PEM")
		}
		if block.Type != "CERTIFICATE" {
			return nil, fmt.Errorf("unexpected PEM block type %q", block.Type)
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("failed to parse certificate: %w", err)
		}
		certificates = append(certificates, cert)
		certPEM = bytes.TrimSpace(rest)
	}
	if len(certificates) == 0 {
		return nil, fmt.Errorf("no certificates found in PEM")
	}
	return certificates, nil
}

// create obtains a certificate and saves it on disk with the key.
func (s *acmeSession) create(ctx context.Context, domain string) error {
	cert, key, err := s.obtainCert(ctx, domain)
	if err != nil {
		return fmt.Errorf("obtain cert for %v: %w", domain, err)
	}
	keyFile := filepath.Join(*certDir, domain+".key")
	if err := writeFileAtomic(keyFile, []byte(key), 0640); err != nil {
		return err
	}
	certFile := filepath.Join(*certDir, domain+".crt")
	if err := writeFileAtomic(certFile, []byte(cert), 0644); err != nil {
		return err
	}
	return nil
}

// obtainCert creates a key and obtains a signed certificate.
// It returns the signed certificate with chain and the key, both PEM encoded.
func (s *acmeSession) obtainCert(ctx context.Context, domain string) (cert, key string, err error) {
	certKey, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		return "", "", fmt.Errorf("cert key: %w", err)
	}

	req := &x509.CertificateRequest{
		Subject:  pkix.Name{CommonName: domain},
		DNSNames: []string{domain},
	}
	csr, err := x509.CreateCertificateRequest(rand.Reader, req, certKey)
	if err != nil {
		return "", "", fmt.Errorf("csr: %w", err)
	}

	client, err := s.getClient(ctx)
	if err != nil {
		return "", "", err
	}

	order, err := authorize(ctx, client, domain)
	if err != nil {
		return "", "", err
	}

	const bundle = true
	certDER, _, err := client.CreateCertFromOrder(ctx, order, csr, bundle)
	if err != nil {
		return "", "", fmt.Errorf("create cert from order: %w", err)
	}

	var certPEM []byte
	for _, b := range certDER {
		b = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: b})
		certPEM = append(certPEM, b...)
	}
	if _, err := parseCertificates(certPEM); err != nil {
		return "", "", fmt.Errorf("parse cert chain: %w", err)
	}

	certKeyDER, err := x509.MarshalPKCS8PrivateKey(certKey)
	if err != nil {
		return "", "", fmt.Errorf("der: %w", err)
	}
	certKeyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: certKeyDER})

	return string(certPEM), string(certKeyPEM), nil
}

// authorize the client to issue certificates for this domain using the http-01 challenge.
func authorize(ctx context.Context, client *acme.Client, domain string) (*acme.Order, error) {
	order, err := client.AuthorizeOrder(ctx, acme.DomainIDs(domain))
	if err != nil {
		return nil, fmt.Errorf("authorize order: %w", err)
	}
	if order.Status == acme.StatusReady {
		return order, nil
	}
	if order.Status != acme.StatusPending {
		return nil, fmt.Errorf("authorize order: unexpected status %v, order URL %v", order.Status, order.URI)
	}

	for _, authzURL := range order.AuthzURLs {
		authorization, err := client.GetAuthorization(ctx, authzURL)
		if err != nil {
			return nil, fmt.Errorf("get authorization: %w", err)
		}
		if authorization.Status != acme.StatusPending {
			continue
		}

		var challenge *acme.Challenge
		for _, c := range authorization.Challenges {
			if c.Type == "http-01" {
				challenge = c
				break
			}
		}
		if challenge == nil {
			return nil, fmt.Errorf("no http-01 challenge offered")
		}
		if !validToken(challenge.Token) {
			return nil, fmt.Errorf("invalid challenge token %q", challenge.Token)
		}

		response, err := client.HTTP01ChallengeResponse(challenge.Token)
		if err != nil {
			return nil, fmt.Errorf("challenge response: %w", err)
		}

		if err := func() error {
			challengeFile := filepath.Join(*acmeDir, challenge.Token)
			if err := writeFileAtomic(challengeFile, []byte(response), 0644); err != nil {
				return fmt.Errorf("could not write challenge: %w", err)
			}
			defer os.Remove(challengeFile)

			if _, err := client.Accept(ctx, challenge); err != nil {
				return fmt.Errorf("accept challenge: %w", err)
			}
			if _, err = client.WaitAuthorization(ctx, authorization.URI); err != nil {
				return fmt.Errorf("authorization: %w", err)
			}
			return nil
		}(); err != nil {
			return nil, err
		}
	}

	order, err = client.WaitOrder(ctx, order.URI)
	if err != nil {
		return nil, fmt.Errorf("wait order: %w", err)
	}
	return order, nil
}
