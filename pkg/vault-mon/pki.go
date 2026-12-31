package vaultmon

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"math"
	"sync"
	"time"

	"github.com/aarnaud/vault-pki-exporter/pkg/vault"
	vaultapi "github.com/hashicorp/vault/api"
	"github.com/mitchellh/mapstructure"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promauto"
	"github.com/spf13/viper"
	"golang.org/x/time/rate"
)

// CRL is a parsed revocation list along with the size of the PEM stored in Vault
type CRL struct {
	*x509.RevocationList
	RawSize int
}

// PKI has details about the Vault PKI Secrets Engine
type PKI struct {
	path                string
	certs               map[string]map[string]*x509.Certificate
	crls                map[string]CRL
	expiredCertsCounter int
	expiredCerts        map[[sha256.Size]byte]struct{}
	vault               *vaultapi.Client
	certsmux            sync.Mutex
	crlmux              sync.Mutex
}

// PKIMon helps watch all the possible PKI secrets engines
type PKIMon struct {
	pkis        map[string]*PKI
	vault       *vaultapi.Client
	mux         sync.Mutex
	Loaded      bool
	CollectCa   bool
	CollectCert bool
}

var loadCertsDuration = promauto.NewHistogram(prometheus.HistogramOpts{
	Name:    "x509_load_certs_duration_seconds",
	Help:    "Duration of loadCerts execution",
	Buckets: prometheus.ExponentialBuckets(1, 3, 10),
})

var loadCasDuration = promauto.NewHistogram(prometheus.HistogramOpts{
	Name:    "x509_load_cas_duration_seconds",
	Help:    "Duration of loadCas execution",
	Buckets: prometheus.ExponentialBuckets(1, 3, 10),
})

var loadCertsLimitDuration = promauto.NewHistogram(prometheus.HistogramOpts{
	Name:    "x509_load_certs_request_limit_gated_duration_seconds",
	Help:    "Duration of time spent throttled waiting to contact Vault during loadCerts execution",
	Buckets: prometheus.ExponentialBuckets(1, 3, 10),
})

// Init makes a new Vault client
func (mon *PKIMon) Init(vault *vaultapi.Client, collectCa bool, collectCert bool) error {
	if !collectCa && !collectCert {
		return errors.New("no collector enabled, set at least one of collect-ca or collect-certs")
	}
	// fail at startup rather than on each refresh
	if _, err := newRequestLimiter(viper.GetFloat64("request_limit"), viper.GetInt("request_limit_burst")); err != nil {
		return err
	}
	mon.vault = vault
	mon.pkis = make(map[string]*PKI)
	mon.CollectCa = collectCa
	mon.CollectCert = collectCert
	return nil
}

// newRequestLimiter limits the requests per second sent to Vault, a limit of 0 disables it.
// A burst of 0 matches the limit, with a minimum of 1 because a limiter without burst rejects every request.
func newRequestLimiter(limit float64, burst int) (*rate.Limiter, error) {
	if math.IsNaN(limit) || limit < 0 {
		return nil, fmt.Errorf("invalid request-limit %v, it must be 0 or more", limit)
	}
	if burst < 0 {
		return nil, fmt.Errorf("invalid request-limit-burst %d, it must be 0 or more", burst)
	}
	if limit == 0 {
		return rate.NewLimiter(rate.Inf, burst), nil
	}
	if burst == 0 {
		burst = max(1, int(min(limit, math.MaxInt32)))
	}
	return rate.NewLimiter(rate.Limit(limit), burst), nil
}

func (mon *PKIMon) loadPKI() error {
	mon.mux.Lock()
	defer mon.mux.Unlock()
	secret, err := mon.vault.Logical().Read("sys/mounts")
	if err != nil {
		return err
	}
	mounts := map[string]*vaultapi.MountOutput{}
	err = mapstructure.Decode(secret.Data, &mounts)
	if err != nil {
		return err
	}

	for name, mount := range mounts {
		if mount.Type == "pki" {
			if _, ok := mon.pkis[name]; !ok {
				pki := PKI{path: name, vault: mon.vault, certs: make(map[string]map[string]*x509.Certificate)}
				mon.pkis[name] = &pki
				slog.Info("PKI loaded", "pki", pki.path)
			}
		}
	}
	return nil
}

// Watch is a continuous loop to load cert and CRL data for later analysis
func (mon *PKIMon) Watch(interval time.Duration) {
	slog.Info("Start watching PKI certs")

	go func() {
		for {
			mon.refresh()
			mon.Loaded = true
			slog.Info("Sleeping after refreshing PKI certs", "interval", interval)
			time.Sleep(interval)
		}
	}()
}

// refresh reloads the PKI list, then the CRLs and certificates of each PKI
func (mon *PKIMon) refresh() {
	slog.Info("Refresh PKI list")
	err := mon.loadPKI()
	if err != nil {
		slog.Error("Error loading PKI", "error", err)
	}
	for _, pki := range mon.pkis {
		pki.clearCerts()

		err := pki.loadCrl()
		if err != nil {
			slog.Error("Error loading CRL", "pki", pki.path, "error", err)
		}

		if mon.CollectCa {
			slog.Info("Refresh PKI CA certificate", "pki", pki.path)
			err := pki.loadCas()
			if err != nil {
				slog.Error("Error loading CA", "pki", pki.path, "error", err)
			}
		}

		if mon.CollectCert {
			slog.Info("Refresh PKI certificate", "pki", pki.path)
			err := pki.loadCerts()
			if err != nil {
				slog.Error("Error loading certs", "pki", pki.path, "error", err)
			}
		}
	}
}

// GetPKIs returns a copy of the PKI engines map, safe to iterate during a refresh
func (mon *PKIMon) GetPKIs() map[string]*PKI {
	mon.mux.Lock()
	defer mon.mux.Unlock()
	return maps.Clone(mon.pkis)
}

func (pki *PKI) getRevokedCertsMap() map[string]struct{} {
	// gather CRLs to determine revoked certs
	revokedCerts := make(map[string]struct{})

	for _, crl := range pki.GetCRLs() {

		// gather revoked certs from the CRL so we can exclude their metrics later
		for _, revokedCert := range crl.RevokedCertificateEntries {
			revokedCerts[revokedCert.SerialNumber.String()] = struct{}{}
		}
	}
	return revokedCerts
}

func (pki *PKI) loadCas() error {

	startTime := time.Now()
	pki.certsmux.Lock()
	defer pki.certsmux.Unlock()
	issuers, err := pki.listIssuers()
	if err != nil {
		return err
	}
	if pki.certs == nil {
		pki.certs = make(map[string]map[string]*x509.Certificate)
		slog.Warn("Initialized an empty certs list", "pki", pki.path)
	}
	revokedCerts := pki.getRevokedCertsMap()
	for _, issuerRef := range issuers {
		local, err := pki.checkIssuerIsLocal(issuerRef)
		if err != nil {
			slog.Error("Failed to check issuer", "pki", pki.path, "issuer", issuerRef, "error", err)
			continue
		}
		if !local {
			continue
		}
		cert, err := pki.loadCertFromVault(fmt.Sprintf("/%s/issuer/%s/json", pki.path, issuerRef))
		if err != nil {
			slog.Error("Failed to load CA certificate", "pki", pki.path, "issuer", issuerRef, "error", err)
			continue
		}

		commonName := cert.Subject.CommonName
		orgUnit := ""
		if len(cert.Subject.OrganizationalUnit) > 0 {
			orgUnit = cert.Subject.OrganizationalUnit[0]
		}
		pki.storeCert(cert, revokedCerts, commonName, orgUnit)

		slog.Debug("Successfully loaded CA cert", "pki", pki.path, "issuer", issuerRef)

	}
	loadCasDuration.Observe(time.Since(startTime).Seconds())
	return nil
}

func (pki *PKI) checkIssuerIsLocal(issuerRef string) (bool, error) {
	secret, err := pki.vault.Logical().Read(fmt.Sprintf("/%s/issuer/%s", pki.path, issuerRef))
	if err != nil {
		return false, fmt.Errorf("error finding CA info at /%s/issuer/%s: %w", pki.path, issuerRef, err)
	}

	if secret == nil {
		return false, fmt.Errorf("no secret found for issuer %s", issuerRef)
	}
	keyId, ok := secret.Data["key_id"].(string)
	if !ok {
		return false, fmt.Errorf("failed to parse issuer key id")
	}
	if keyId == "" {
		slog.Info("Issuer has no Key ID, it's unlikely an issuer local to this mount", "pki", pki.path, "issuer", issuerRef)
		return false, nil
	}
	return true, nil
}

func (pki *PKI) loadCertFromVault(path string) (*x509.Certificate, error) {

	secret, err := pki.vault.Logical().Read(path)
	if err != nil {
		return nil, fmt.Errorf("error finding cert for %s at %s: %w", pki.path, path, err)
	}

	if secret == nil {
		return nil, fmt.Errorf("no secret found for certificate for %s at %s", pki.path, path)
	}

	secretCert := vault.SecretCertificate{}
	err = mapstructure.Decode(secret.Data, &secretCert)
	if err != nil {
		return nil, fmt.Errorf("failed to decode certificate secret at %s: %w", path, err)
	}

	block, _ := pem.Decode([]byte(secretCert.Certificate))
	if block == nil {
		return nil, fmt.Errorf("certificate PEM missing or invalid at %s", path)
	}

	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("failed to parse certificate at %s: %w", path, err)
	}

	return cert, nil
}

func (pki *PKI) loadCrl() error {
	pki.crlmux.Lock()
	defer pki.crlmux.Unlock()

	// List all issuers to get multiple CRLs per PKI engine
	issuers, err := pki.listIssuers()
	if err != nil {
		return err
	}

	if pki.crls == nil {
		pki.crls = make(map[string]CRL)
		slog.Warn("Initialized an empty certs list", "pki", pki.path)
	}

	for _, issuerRef := range issuers {
		crl, err := pki.loadCrlForIssuer(issuerRef)
		if err != nil {
			slog.Error("Failed to load CRL", "pki", pki.path, "issuer", issuerRef, "error", err)
		} else {
			pki.crls[issuerRef] = crl
		}
	}

	return nil
}

func (pki *PKI) listIssuers() ([]string, error) {

	// Request PKI engine Vault issuers
	secret, err := pki.vault.Logical().List(fmt.Sprintf("%s/issuers", pki.path))
	if err != nil {
		return nil, fmt.Errorf("error listing issuers: %w", err)
	}

	if secret == nil || secret.Data == nil {
		return []string{}, nil
	}

	// The key under which issuers are listed might vary, so adjust "keys" accordingly
	issuerRefs, ok := secret.Data["keys"].([]interface{})
	if !ok {
		return nil, fmt.Errorf("failed to parse issuer list")
	}

	issuers := make([]string, len(issuerRefs))
	for i, ref := range issuerRefs {
		issuer, ok := ref.(string)
		if !ok {
			return nil, fmt.Errorf("invalid issuer reference type")
		}
		issuers[i] = issuer
	}

	return issuers, nil
}

func (pki *PKI) loadCrlForIssuer(issuerRef string) (CRL, error) {
	secret, err := pki.vault.Logical().Read(fmt.Sprintf("/%s/issuer/%s/crl", pki.path, issuerRef))
	if err != nil {
		return CRL{}, fmt.Errorf("error finding CRL at /%s/issuer/%s/crl: %w", pki.path, issuerRef, err)
	}

	if secret == nil {
		return CRL{}, fmt.Errorf("no secret found for issuer %s", issuerRef)
	}

	crlData, ok := secret.Data["crl"].(string)
	if !ok || crlData == "" {
		return CRL{}, fmt.Errorf("CRL data missing or invalid for issuer %s", issuerRef)
	}

	block, _ := pem.Decode([]byte(crlData))
	if block == nil {
		return CRL{}, fmt.Errorf("failed to parse PEM block for issuer %s", issuerRef)
	}

	crl, err := x509.ParseRevocationList(block.Bytes)
	if err != nil {
		return CRL{}, fmt.Errorf("error parsing CRL for issuer %s: %w", issuerRef, err)
	}

	slog.Debug("Successfully loaded CRL", "pki", pki.path, "issuer", issuerRef)

	return CRL{RevocationList: crl, RawSize: len(crlData)}, nil
}

func (pki *PKI) storeCert(cert *x509.Certificate, revokedCerts map[string]struct{}, commonName string, orgUnit string) {
	if _, exists := pki.certs[commonName]; !exists {
		pki.certs[commonName] = make(map[string]*x509.Certificate)
	}

	// if cert is revoked, never add it to the map
	if _, isRevoked := revokedCerts[cert.SerialNumber.String()]; isRevoked {
		slog.Debug("Cert rejected as it is revoked", "pki", pki.path, "serial", cert.SerialNumber.String(), "common_name", cert.Subject.CommonName, "organizational_unit", cert.Subject.OrganizationalUnit)
		return
	}

	// if cert is in map already or the new cert has a *later* expiration date, update map
	// handles renewal of existing cert smoothly
	if existingCert, ok := pki.certs[commonName][orgUnit]; !ok || existingCert.NotAfter.Before(cert.NotAfter) {
		pki.certs[commonName][orgUnit] = cert
		slog.Debug("Updated certificate in map", "pki", pki.path, "serial", cert.SerialNumber.String(), "common_name", cert.Subject.CommonName, "organizational_unit", cert.Subject.OrganizationalUnit)
	}

	if cert.NotAfter.Before(time.Now()) {
		// a CA can be loaded both as an issuer and as a certificate, count it once
		pki.expiredCerts[sha256.Sum256(cert.Raw)] = struct{}{}
		pki.expiredCertsCounter = len(pki.expiredCerts)
		slog.Debug("Cert rejected as it is expired", "pki", pki.path, "serial", cert.SerialNumber.String(), "common_name", cert.Subject.CommonName, "organizational_unit", cert.Subject.OrganizationalUnit)
		// we still want metrics if a cert is expired so don't return
	}

}

func (pki *PKI) loadCerts() error {

	startTime := time.Now()
	pki.certsmux.Lock()
	defer pki.certsmux.Unlock()

	if pki.certs == nil {
		pki.certs = make(map[string]map[string]*x509.Certificate)
		slog.Warn("Initialized an empty certs list", "pki", pki.path)
	}

	secret, err := pki.vault.Logical().List(fmt.Sprintf("%scerts", pki.path))
	if err != nil {
		return err
	}
	if secret == nil || secret.Data == nil {
		// if path has no certs, exit straight away
		// before hitting a segfault
		return nil
	}

	serialsList := vault.SecretList{}
	err = mapstructure.Decode(secret.Data, &serialsList)
	if err != nil {
		return err
	}

	// determine batch size dynamically based on the length of serialsList.Keys
	batchSizePercentage := viper.GetFloat64("batch_size_percent")

	// use float divison and round
	batchSize := int(float64(len(serialsList.Keys)) * (batchSizePercentage / 100.0))
	if batchSize < 1 {
		batchSize = 1
	}

	limiter, err := newRequestLimiter(viper.GetFloat64("request_limit"), viper.GetInt("request_limit_burst"))
	if err != nil {
		return err
	}

	// gather CRLs to determine revoked certs
	revokedCerts := pki.getRevokedCertsMap()
	// loop in batches via waitgroups to make this much faster for large vault installations
	for i := 0; i < len(serialsList.Keys); i += batchSize {
		end := i + batchSize
		if end > len(serialsList.Keys) {
			end = len(serialsList.Keys)
		}
		batchKeys := serialsList.Keys[i:end]

		var wg sync.WaitGroup
		slog.Info("Processing batch of certs", "pki", pki.path, "batchsize", len(batchKeys), "total_size", len(serialsList.Keys))

		// add a mutex for protecting concurrent access to the certs map
		var certsMux sync.Mutex
		for _, serial := range batchKeys {
			wg.Add(1)
			go func(serial string) {
				defer wg.Done()

				waitStart := time.Now()
				err := limiter.Wait(context.Background())
				if err != nil {
					slog.Error("Error waiting for request limiter", "error", err)
					return
				}
				loadCertsLimitDuration.Observe(time.Since(waitStart).Seconds())

				cert, err := pki.loadCertFromVault(fmt.Sprintf("%scert/%s", pki.path, serial))
				if err != nil {
					slog.Error("Failed to load certificate", "pki", pki.path, "serial", serial, "error", err)
					return
				}

				commonName := cert.Subject.CommonName
				orgUnit := ""
				// define certs by their commonName and *Subject* (not issuer) OU
				if len(cert.Subject.OrganizationalUnit) > 0 {
					orgUnit = cert.Subject.OrganizationalUnit[0]
				}

				certsMux.Lock()
				pki.storeCert(cert, revokedCerts, commonName, orgUnit)
				certsMux.Unlock()
			}(serial)
		}
		wg.Wait()
	}
	loadCertsDuration.Observe(time.Since(startTime).Seconds())
	return nil
}

func (pki *PKI) clearCerts() {
	pki.certsmux.Lock()
	pki.certs = make(map[string]map[string]*x509.Certificate)
	// reset expired certs to avoid counter creep
	pki.expiredCerts = make(map[[sha256.Size]byte]struct{})
	pki.expiredCertsCounter = 0
	pki.certsmux.Unlock()
}

// GetCRLs returns a copy of the CRLs map, safe to iterate during a refresh
func (pki *PKI) GetCRLs() map[string]CRL {
	pki.crlmux.Lock()
	defer pki.crlmux.Unlock()
	return maps.Clone(pki.crls)
}

// GetCerts returns a copy of the certificates map, safe to iterate during a refresh
func (pki *PKI) GetCerts() map[string]map[string]*x509.Certificate {
	certs, _ := pki.snapshotCerts()
	return certs
}

// snapshotCerts returns a copy of the certificates map and the matching count of expired certificates
func (pki *PKI) snapshotCerts() (map[string]map[string]*x509.Certificate, int) {
	pki.certsmux.Lock()
	defer pki.certsmux.Unlock()
	certs := make(map[string]map[string]*x509.Certificate, len(pki.certs))
	for commonName, orgUnits := range pki.certs {
		certs[commonName] = maps.Clone(orgUnits)
	}
	return certs, pki.expiredCertsCounter
}
