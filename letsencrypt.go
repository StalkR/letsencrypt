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
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"log"
	"maps"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"syscall"
	"time"

	"golang.org/x/crypto/acme"
)

var (
	domains = flag.String("domains", "", "List of domains to manage.")
	certDir = flag.String("cert_dir", "", "Certificates and keys directory.")
	acmeDir = flag.String("acme_dir", "", "ACME challenge directory.")
	acmeURL = flag.String("acme_url", acme.LetsEncryptURL, "ACME directory URL.")
	profile = flag.String("profile", "", "ACME certificate profile (optional, e.g. tlsserver, shortlived).")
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
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	session := &acmeSession{}

	failed := false
	for _, domain := range parseDomains(*domains) {
		if ctx.Err() != nil {
			failed = true
			break
		}
		if err := session.manage(ctx, domain); err != nil {
			log.Printf("[-] %v: %v", domain, err)
			failed = true
		}
	}
	if failed {
		os.Exit(1)
	}
}

// parseDomains splits a comma-separated list into normalized, deduplicated, sorted domains.
func parseDomains(raw string) []string {
	seen := make(map[string]bool)
	for _, d := range strings.Split(raw, ",") {
		if d = strings.ToLower(strings.TrimSpace(d)); d != "" {
			seen[d] = true
		}
	}
	return slices.Sorted(maps.Keys(seen))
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
	if err := writeFile(path, keyPEM, 0600); err != nil {
		return nil, fmt.Errorf("write account key: %w", err)
	}
	log.Printf("[+] created account key %v", path)
	return accountKey, nil
}

// domainRE sanity-checks domain names (1-253 chars, safe for file paths).
var domainRE = regexp.MustCompile(`^[A-Za-z0-9][-A-Za-z0-9.]{0,252}$`)

// manage creates and updates certificates for a domain as needed.
func (s *acmeSession) manage(ctx context.Context, domain string) error {
	// Reject "account" because it is reserved for account.key in certDir.
	if strings.EqualFold(domain, "account") || !domainRE.MatchString(domain) {
		return fmt.Errorf("invalid domain %q", domain)
	}
	certFile := filepath.Join(*certDir, domain+".crt")
	certPEM, err := os.ReadFile(certFile)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			log.Printf("[+] %v: no cert, creating", domain)
			return s.issue(ctx, domain)
		}
		return fmt.Errorf("read cert: %w", err)
	}
	certs, err := parseCertificates(certPEM)
	if err != nil {
		return err
	}
	cert := findCert(certs, domain)
	if cert == nil {
		return fmt.Errorf("cert not found in chain")
	}
	keyFile := filepath.Join(*certDir, domain+".key")
	keyPEM, err := os.ReadFile(keyFile)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			log.Printf("[+] %v: no key, creating", domain)
			return s.issue(ctx, domain)
		}
		return fmt.Errorf("read key: %w", err)
	}
	if _, err := tls.X509KeyPair(certPEM, keyPEM); err != nil {
		return fmt.Errorf("cert/key pair: %w", err)
	}
	if !needsRenewal(cert) {
		log.Printf("[*] %v: expires %v, nothing to do", domain, cert.NotAfter)
		return nil
	}
	log.Printf("[+] %v: expires %v, updating", domain, cert.NotAfter)
	return s.issue(ctx, domain)
}

// writeFile writes data to path via a temporary file and rename.
func writeFile(path string, data []byte, perm os.FileMode) error {
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, perm); err != nil {
		os.Remove(tmp)
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		os.Remove(tmp)
		return err
	}
	return nil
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

// issue obtains a certificate and saves it on disk with the key.
func (s *acmeSession) issue(ctx context.Context, domain string) error {
	cert, key, err := s.obtainCert(ctx, domain)
	if err != nil {
		return fmt.Errorf("obtain cert: %w", err)
	}
	keyFile := filepath.Join(*certDir, domain+".key")
	if err := writeFile(keyFile, key, 0640); err != nil {
		return err
	}
	certFile := filepath.Join(*certDir, domain+".crt")
	if err := writeFile(certFile, cert, 0644); err != nil {
		return err
	}
	return nil
}

// obtainCert creates a key and obtains a signed certificate.
// It returns the signed certificate with chain and the key, both PEM encoded.
func (s *acmeSession) obtainCert(ctx context.Context, domain string) (cert, key []byte, err error) {
	certKey, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		return nil, nil, fmt.Errorf("cert key: %w", err)
	}

	req := &x509.CertificateRequest{
		Subject:  pkix.Name{CommonName: domain},
		DNSNames: []string{domain},
	}
	csr, err := x509.CreateCertificateRequest(rand.Reader, req, certKey)
	if err != nil {
		return nil, nil, fmt.Errorf("csr: %w", err)
	}

	client, err := s.getClient(ctx)
	if err != nil {
		return nil, nil, err
	}

	order, err := authorize(ctx, client, domain)
	if err != nil {
		return nil, nil, err
	}

	const bundle = true
	certDER, _, err := client.CreateCertFromOrder(ctx, order, csr, bundle)
	if err != nil {
		return nil, nil, fmt.Errorf("create cert from order: %w", err)
	}

	var certPEM []byte
	for _, b := range certDER {
		b = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: b})
		certPEM = append(certPEM, b...)
	}
	if _, err := parseCertificates(certPEM); err != nil {
		return nil, nil, fmt.Errorf("parse cert chain: %w", err)
	}

	certKeyDER, err := x509.MarshalPKCS8PrivateKey(certKey)
	if err != nil {
		return nil, nil, fmt.Errorf("der: %w", err)
	}
	certKeyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: certKeyDER})

	return certPEM, certKeyPEM, nil
}

// tokenRE matches RFC 8555 §8.3 base64url challenge tokens.
var tokenRE = regexp.MustCompile(`^[A-Za-z0-9_-]+$`)

// authorize the client to issue certificates for this domain using the http-01 challenge.
func authorize(ctx context.Context, client *acme.Client, domain string) (*acme.Order, error) {
	var opts []acme.OrderOption
	if *profile != "" {
		opts = append(opts, acme.WithOrderIssuanceProfile(acme.ProfileName(*profile)))
	}
	order, err := client.AuthorizeOrder(ctx, acme.DomainIDs(domain), opts...)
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
		if authorization.Status == acme.StatusValid {
			continue
		}
		if authorization.Status != acme.StatusPending {
			return nil, fmt.Errorf("authorization %v: unexpected status %v", authzURL, authorization.Status)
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
		if !tokenRE.MatchString(challenge.Token) {
			return nil, fmt.Errorf("invalid challenge token %q", challenge.Token)
		}

		response, err := client.HTTP01ChallengeResponse(challenge.Token)
		if err != nil {
			return nil, fmt.Errorf("challenge response: %w", err)
		}

		if err := func() error {
			challengeFile := filepath.Join(*acmeDir, challenge.Token)
			if err := writeFile(challengeFile, []byte(response), 0644); err != nil {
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
