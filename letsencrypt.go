/*
Binary letsencrypt manages Let's Encrypt certificates.

Given:
- a list of domains
- a directory where to put the http-01 acme challenges for those domains
- a directory where to save the certificates and keys

It handles everything from creation to update before it expires.
Call it with cron regularly (e.g. daily) and you are all set.

A temporary account key is created as needed and not saved.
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
	"os"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/crypto/acme"
)

var (
	domains   = flag.String("domains", "", "List of domains to manage.")
	certDir   = flag.String("cert_dir", "", "Certificates and keys directory.")
	acmeDir   = flag.String("acme_dir", "", "ACME challenge directory.")
	directory = flag.String("directory", acme.LetsEncryptURL, "ACME directory URL.")
)

const (
	// updateBefore is the delay to update certificates before expiration.
	updateBefore = 30 * 24 * time.Hour // 30 days
	userAgent    = "github.com/StalkR/letsencrypt"
)

func main() {
	flag.Parse()
	if *domains == "" || *certDir == "" || *acmeDir == "" {
		flag.Usage()
		os.Exit(1)
	}
	ctx := context.Background()

	for _, domain := range strings.Split(*domains, ",") {
		if err := manage(ctx, domain); err != nil {
			log.Print(err)
		}
	}
}

// manage creates and updates certificates for a domain as needed.
func manage(ctx context.Context, domain string) error {
	certFile := filepath.Join(*certDir, domain+".crt")
	certPEM, err := os.ReadFile(certFile)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			log.Printf("[+] %v: no cert, creating", domain)
			return create(ctx, domain)
		}
		return fmt.Errorf("could not read cert for %v: %w", domain, err)
	}
	certs, err := parseCertificates(certPEM)
	if err != nil {
		return err
	}
	var cert *x509.Certificate
	for _, e := range certs {
		if e.Subject.CommonName == domain {
			cert = e
		}
	}
	if cert == nil {
		return fmt.Errorf("cert for %v not found in chain", domain)
	}
	if time.Now().Add(updateBefore).Before(cert.NotAfter) {
		log.Printf("[*] %v: expires %v, nothing to do", domain, cert.NotAfter)
		return nil
	}
	log.Printf("[+] %v: expires %v, updating", domain, cert.NotAfter)
	return create(ctx, domain)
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
func create(ctx context.Context, domain string) error {
	cert, key, err := obtainCert(ctx, domain)
	if err != nil {
		return fmt.Errorf("obtain cert for %v: %w", domain, err)
	}
	certFile := filepath.Join(*certDir, domain+".crt")
	if err := os.WriteFile(certFile, []byte(cert), 0644); err != nil {
		return err
	}
	keyFile := filepath.Join(*certDir, domain+".key")
	if err := os.WriteFile(keyFile, []byte(key), 0640); err != nil {
		return err
	}
	return nil
}

// obtainCert creates a key and obtains a signed certificate.
// It returns the signed certificate with chain and the key, both PEM encoded.
// A temporary account key is created and not saved.
func obtainCert(ctx context.Context, domain string) (cert, key string, err error) {
	certKey, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		return "", "", fmt.Errorf("cert key: %w", err)
	}

	req := &x509.CertificateRequest{
		Subject: pkix.Name{CommonName: domain},
	}
	csr, err := x509.CreateCertificateRequest(rand.Reader, req, certKey)
	if err != nil {
		return "", "", fmt.Errorf("csr: %w", err)
	}

	accountKey, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		return "", "", fmt.Errorf("account key: %w", err)
	}
	client := &acme.Client{
		Key:          accountKey,
		DirectoryURL: *directory,
		UserAgent:    userAgent,
	}
	if _, err = client.Register(ctx, &acme.Account{}, acme.AcceptTOS); err != nil {
		return "", "", fmt.Errorf("register: %w", err)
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
		return "", "", fmt.Errorf("validate cert chain: %w", err)
	}

	certKeyDER, err := x509.MarshalPKCS8PrivateKey(certKey)
	if err != nil {
		return "", "", fmt.Errorf("der: %w", err)
	}
	certKeyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: certKeyDER})

	return string(certPEM), string(certKeyPEM), nil
}

// authorize authorizes the client to issue certificates for this domain
// by going through the http-01 challenge.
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

		response, err := client.HTTP01ChallengeResponse(challenge.Token)
		if err != nil {
			return nil, fmt.Errorf("challenge response: %w", err)
		}

		challengeFile := filepath.Join(*acmeDir, challenge.Token)
		if err := os.WriteFile(challengeFile, []byte(response), 0644); err != nil {
			return nil, fmt.Errorf("could not write challenge: %w", err)
		}
		defer os.Remove(challengeFile)

		if _, err := client.Accept(ctx, challenge); err != nil {
			return nil, fmt.Errorf("accept challenge: %w", err)
		}
		if _, err = client.WaitAuthorization(ctx, authorization.URI); err != nil {
			return nil, fmt.Errorf("authorization: %w", err)
		}
	}

	order, err = client.WaitOrder(ctx, order.URI)
	if err != nil {
		return nil, fmt.Errorf("wait order: %w", err)
	}
	return order, nil
}
