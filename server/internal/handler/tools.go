package handler

import (
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"math/big"
	"net/http"
	"regexp"
	"strings"
	"time"

	"singplane/server/internal/db"
)

func generateReality(_ http.ResponseWriter, _ *http.Request) (any, error) {
	key, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	var shortID [4]byte
	if _, err := rand.Read(shortID[:]); err != nil {
		return nil, err
	}
	return db.Record{
		"private_key": base64.RawURLEncoding.EncodeToString(key.Bytes()),
		"public_key":  base64.RawURLEncoding.EncodeToString(key.PublicKey().Bytes()),
		"short_id":    hex.EncodeToString(shortID[:]),
	}, nil
}

var hostnameLabel = regexp.MustCompile(`^[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?$`)

func generateHY2Cert(_ http.ResponseWriter, r *http.Request) (any, error) {
	var req struct {
		SNI string `json:"sni"`
	}
	if err := decode(r, &req); err != nil {
		return nil, err
	}
	sni := strings.TrimSpace(req.SNI)
	if sni == "" {
		sni = "www.cloudflare.com"
	}
	if len(sni) > 253 {
		return nil, bad("invalid SNI hostname")
	}
	for _, label := range strings.Split(sni, ".") {
		if !hostnameLabel.MatchString(label) {
			return nil, bad("invalid SNI hostname")
		}
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return nil, err
	}
	now := time.Now()
	cert := &x509.Certificate{
		SerialNumber:          serial.Add(serial, big.NewInt(1)),
		Subject:               pkix.Name{CommonName: sni},
		DNSNames:              []string{sni},
		NotBefore:             now,
		NotAfter:              now.AddDate(10, 0, 0),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, cert, cert, &key.PublicKey, key)
	if err != nil {
		return nil, err
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, err
	}
	return db.Record{
		"sni":          sni,
		"tls_cert_pem": string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})),
		"tls_key_pem":  string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})),
	}, nil
}
