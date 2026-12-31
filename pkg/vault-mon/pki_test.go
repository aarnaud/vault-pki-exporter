package vaultmon

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"maps"
	"math"
	"math/big"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	vaultapi "github.com/hashicorp/vault/api"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/spf13/viper"
	"golang.org/x/time/rate"
)

const testMount = "pki/"

type testIssuer struct {
	cert     string // PEM returned by issuer/<ref>/json
	crl      string
	external bool // imported without its private key
}

// fakeVault serves the few Vault endpoints used by the exporter
type fakeVault struct {
	issuers     map[string]testIssuer
	certs       map[string]string // serial => PEM
	failIssuers bool
}

func (f *fakeVault) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	reply := func(data any) {
		_ = json.NewEncoder(w).Encode(map[string]any{"data": data})
	}
	// the exporter builds some paths with a double slash
	path := strings.ReplaceAll(strings.TrimPrefix(r.URL.Path, "/v1/"), "//", "/")
	path = strings.TrimPrefix(path, "/")

	if path == "sys/mounts" {
		reply(map[string]any{testMount: map[string]any{"type": "pki"}})
		return
	}

	parts := strings.Split(strings.TrimPrefix(path, testMount), "/")
	switch parts[0] {
	case "issuers":
		if f.failIssuers {
			http.Error(w, `{"errors":["permission denied"]}`, http.StatusForbidden)
			return
		}
		keys := []string{}
		for ref := range f.issuers {
			keys = append(keys, ref)
		}
		reply(map[string]any{"keys": keys})
	case "certs":
		keys := []string{}
		for serial := range f.certs {
			keys = append(keys, serial)
		}
		reply(map[string]any{"keys": keys})
	case "cert":
		reply(map[string]any{"certificate": f.certs[parts[1]]})
	case "issuer":
		issuer := f.issuers[parts[1]]
		switch {
		case len(parts) == 2:
			keyID := "some-key"
			if issuer.external {
				keyID = ""
			}
			reply(map[string]any{"key_id": keyID})
		case parts[2] == "json":
			reply(map[string]any{"certificate": issuer.cert})
		case parts[2] == "crl":
			reply(map[string]any{"crl": issuer.crl})
		}
	default:
		http.NotFound(w, r)
	}
}

type testCA struct {
	t    *testing.T
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
	pem  string
}

func newTestCA(t *testing.T, commonName string, serial int64, notAfter time.Time) *testCA {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ca := &testCA{t: t, key: key}
	ca.pem = ca.sign(&x509.Certificate{
		SerialNumber:          big.NewInt(serial),
		Subject:               pkix.Name{CommonName: commonName},
		NotBefore:             time.Now().Add(-48 * time.Hour),
		NotAfter:              notAfter,
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		SubjectKeyId:          []byte{byte(serial)},
	})
	block, _ := pem.Decode([]byte(ca.pem))
	if ca.cert, err = x509.ParseCertificate(block.Bytes); err != nil {
		t.Fatal(err)
	}
	return ca
}

func (ca *testCA) sign(template *x509.Certificate) string {
	ca.t.Helper()
	parent := ca.cert
	if parent == nil {
		parent = template
	}
	der, err := x509.CreateCertificate(rand.Reader, template, parent, &ca.key.PublicKey, ca.key)
	if err != nil {
		ca.t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}

func (ca *testCA) issue(commonName string, serial int64) string {
	return ca.sign(&x509.Certificate{
		SerialNumber: big.NewInt(serial),
		Subject:      pkix.Name{CommonName: commonName},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
	})
}

func (ca *testCA) crl(revoked ...int64) string {
	ca.t.Helper()
	list := &x509.RevocationList{
		Number:     big.NewInt(1),
		ThisUpdate: time.Now().Add(-time.Hour),
		NextUpdate: time.Now().Add(time.Hour),
	}
	for _, serial := range revoked {
		list.RevokedCertificateEntries = append(list.RevokedCertificateEntries, x509.RevocationListEntry{
			SerialNumber: big.NewInt(serial), RevocationTime: time.Now(),
		})
	}
	der, err := x509.CreateRevocationList(rand.Reader, list, ca.cert, ca.key)
	if err != nil {
		ca.t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "X509 CRL", Bytes: der}))
}

func newTestMon(t *testing.T, fake *fakeVault, collectCa, collectCerts bool) *PKIMon {
	t.Helper()
	server := httptest.NewServer(fake)
	t.Cleanup(server.Close)

	config := vaultapi.DefaultConfig()
	config.Address = server.URL
	client, err := vaultapi.NewClient(config)
	if err != nil {
		t.Fatal(err)
	}

	// load every certificate in a single concurrent batch
	viper.Set("batch_size_percent", 100.0)
	t.Cleanup(viper.Reset)

	mon := &PKIMon{}
	if err := mon.Init(client, collectCa, collectCerts); err != nil {
		t.Fatal(err)
	}
	return mon
}

// refresh fails the test instead of blocking forever on a deadlock
func refresh(t *testing.T, mon *PKIMon) {
	t.Helper()
	done := make(chan struct{})
	go func() {
		defer close(done)
		mon.refresh()
	}()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("refresh is blocked")
	}
}

func commonNames(mon *PKIMon) []string {
	names := []string{}
	for name, orgUnits := range mon.GetPKIs()[testMount].GetCerts() {
		if len(orgUnits) > 0 {
			names = append(names, name)
		}
	}
	slices.Sort(names)
	return names
}

func assertCommonNames(t *testing.T, mon *PKIMon, want ...string) {
	t.Helper()
	if got := commonNames(mon); !slices.Equal(got, want) {
		t.Errorf("collected %q, want %q", got, want)
	}
}

func TestInitRequiresACollector(t *testing.T) {
	if err := (&PKIMon{}).Init(nil, false, false); err == nil {
		t.Error("expected an error when both collectors are disabled")
	}
}

func TestCollectors(t *testing.T) {
	valid := time.Now().Add(time.Hour)
	local := newTestCA(t, "local-ca", 1, valid)
	external := newTestCA(t, "external-ca", 2, valid)
	fake := &fakeVault{
		issuers: map[string]testIssuer{
			"local":    {cert: local.pem, crl: local.crl(11)},
			"external": {cert: external.pem, crl: external.crl(), external: true},
		},
		certs: map[string]string{
			"10": local.issue("leaf", 10),
			"11": local.issue("revoked-leaf", 11),
		},
	}

	for _, tc := range []struct {
		name                    string
		collectCa, collectCerts bool
		want                    []string
	}{
		{"ca only", true, false, []string{"local-ca"}},
		{"certs only", false, true, []string{"leaf"}},
		{"both", true, true, []string{"leaf", "local-ca"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			mon := newTestMon(t, fake, tc.collectCa, tc.collectCerts)
			refresh(t, mon)
			assertCommonNames(t, mon, tc.want...)
			if got := len(mon.GetPKIs()[testMount].GetCRLs()); got != 2 {
				t.Errorf("loaded %d CRLs, want 2", got)
			}
		})
	}
}

func TestRevokedCertsDoNotBlockTheBatch(t *testing.T) {
	ca := newTestCA(t, "ca", 1, time.Now().Add(time.Hour))
	fake := &fakeVault{
		issuers: map[string]testIssuer{"ca": {cert: ca.pem, crl: ca.crl(10, 11, 12)}},
		certs: map[string]string{
			"10": ca.issue("revoked-1", 10),
			"11": ca.issue("revoked-2", 11),
			"12": ca.issue("revoked-3", 12),
			"13": ca.issue("leaf", 13),
		},
	}
	mon := newTestMon(t, fake, false, true)
	refresh(t, mon)
	assertCommonNames(t, mon, "leaf")
}

func TestInvalidCaIsSkipped(t *testing.T) {
	ca := newTestCA(t, "good-ca", 1, time.Now().Add(time.Hour))
	fake := &fakeVault{issuers: map[string]testIssuer{
		"good":    {cert: ca.pem, crl: ca.crl()},
		"invalid": {cert: "not a certificate", crl: ca.crl()},
	}}
	mon := newTestMon(t, fake, true, false)
	refresh(t, mon)
	assertCommonNames(t, mon, "good-ca")
}

func TestLoadCasReportsIssuerListingError(t *testing.T) {
	mon := newTestMon(t, &fakeVault{failIssuers: true}, true, false)
	if err := mon.loadPKI(); err != nil {
		t.Fatal(err)
	}
	if err := mon.GetPKIs()[testMount].loadCas(); err == nil {
		t.Error("expected an error when issuers cannot be listed")
	}
}

func TestExpiredCaIsCountedOnce(t *testing.T) {
	ca := newTestCA(t, "expired-ca", 1, time.Now().Add(-time.Hour))
	fake := &fakeVault{
		issuers: map[string]testIssuer{"ca": {cert: ca.pem, crl: ca.crl()}},
		// Vault also lists the CAs it generated with the other certificates
		certs: map[string]string{"1": ca.pem},
	}
	for _, collectCerts := range []bool{false, true} {
		mon := newTestMon(t, fake, true, collectCerts)
		for range 3 {
			refresh(t, mon)
		}
		if got := mon.GetPKIs()[testMount].expiredCertsCounter; got != 1 {
			t.Errorf("collectCerts=%t: counted %d expired certs, want 1", collectCerts, got)
		}
	}
}

// Go aborts the process when a map is written while being iterated
func TestReadersCanIterateDuringRefresh(t *testing.T) {
	ca := newTestCA(t, "ca", 1, time.Now().Add(time.Hour))
	fake := &fakeVault{
		issuers: map[string]testIssuer{"ca": {cert: ca.pem, crl: ca.crl()}},
		certs:   map[string]string{},
	}
	for serial := int64(10); serial < 30; serial++ {
		name := big.NewInt(serial).String()
		fake.certs[name] = ca.issue("leaf-"+name, serial)
	}
	mon := newTestMon(t, fake, true, true)
	refresh(t, mon)

	stop := make(chan struct{})
	var reader sync.WaitGroup
	reader.Go(func() {
		for {
			select {
			case <-stop:
				return
			default:
				commonNames(mon)
				for range mon.GetPKIs()[testMount].GetCRLs() {
				}
			}
		}
	})
	for range 10 {
		refresh(t, mon)
	}
	close(stop)
	reader.Wait()
}

func TestFractionalRequestLimitLoadsCerts(t *testing.T) {
	ca := newTestCA(t, "ca", 1, time.Now().Add(time.Hour))
	fake := &fakeVault{
		issuers: map[string]testIssuer{"ca": {cert: ca.pem, crl: ca.crl()}},
		certs:   map[string]string{"10": ca.issue("leaf", 10)},
	}
	mon := newTestMon(t, fake, false, true)
	viper.Set("request_limit", 0.5)
	viper.Set("request_limit_burst", 0)
	refresh(t, mon)
	assertCommonNames(t, mon, "leaf")
}

func TestNewRequestLimiter(t *testing.T) {
	for _, tc := range []struct {
		limit     float64
		burst     int
		wantLimit rate.Limit
		wantBurst int
	}{
		{0, 0, rate.Inf, 0},
		{0.5, 0, 0.5, 1},
		{0.5, 3, 0.5, 3},
		{1, 0, 1, 1},
		{20.9, 0, 20.9, 20},
		{20, 5, 20, 5},
		{1e300, 0, 1e300, math.MaxInt32},
	} {
		limiter, err := newRequestLimiter(tc.limit, tc.burst)
		if err != nil {
			t.Errorf("limit %v, burst %d: %v", tc.limit, tc.burst, err)
			continue
		}
		if limiter.Limit() != tc.wantLimit || limiter.Burst() != tc.wantBurst {
			t.Errorf("limit %v, burst %d: got %v, %d, want %v, %d", tc.limit, tc.burst,
				limiter.Limit(), limiter.Burst(), tc.wantLimit, tc.wantBurst)
		}
		if !limiter.Allow() {
			t.Errorf("limit %v, burst %d: first request is rejected", tc.limit, tc.burst)
		}
	}
}

func TestInitRejectsInvalidRequestLimits(t *testing.T) {
	t.Cleanup(viper.Reset)
	for _, tc := range []struct {
		limit float64
		burst int
	}{{-1, 0}, {-0.5, 10}, {math.NaN(), 0}, {10, -1}, {0, -1}} {
		viper.Set("request_limit", tc.limit)
		viper.Set("request_limit_burst", tc.burst)
		if err := (&PKIMon{}).Init(nil, false, true); err == nil {
			t.Errorf("limit %v, burst %d: expected an error", tc.limit, tc.burst)
		}
	}
}

// crlByteSizes returns the x509_crl_byte_size metric by issuer
func crlByteSizes(t *testing.T, registry *prometheus.Registry) map[string]int {
	t.Helper()
	families, err := registry.Gather()
	if err != nil {
		t.Fatal(err)
	}
	sizes := map[string]int{}
	for _, family := range families {
		if family.GetName() != "x509_crl_byte_size" {
			continue
		}
		for _, metric := range family.GetMetric() {
			for _, label := range metric.GetLabel() {
				if label.GetName() == "issuer" {
					sizes[label.GetValue()] = int(metric.GetGauge().GetValue())
				}
			}
		}
	}
	return sizes
}

// Run with -race, this also checks that metrics can be updated during a refresh
func TestCrlByteSizeIsPerIssuer(t *testing.T) {
	valid := time.Now().Add(time.Hour)
	small, large := newTestCA(t, "small", 1, valid), newTestCA(t, "large", 2, valid)
	smallCrl, largeCrl := small.crl(), large.crl(10, 11, 12, 13, 14)
	fake := &fakeVault{
		issuers: map[string]testIssuer{
			"small": {cert: small.pem, crl: smallCrl},
			"large": {cert: large.pem, crl: largeCrl},
		},
		certs: map[string]string{
			"20": small.issue("leaf", 20),
			"1":  newTestCA(t, "expired", 3, time.Now().Add(-time.Hour)).pem,
		},
	}
	mon := newTestMon(t, fake, false, true)
	refresh(t, mon)

	registry := prometheus.NewRegistry()
	defaultRegisterer := prometheus.DefaultRegisterer
	prometheus.DefaultRegisterer = registry
	t.Cleanup(func() { prometheus.DefaultRegisterer = defaultRegisterer })
	PromWatchCerts(mon, 5*time.Millisecond)

	want := map[string]int{"small": len(smallCrl), "large": len(largeCrl)}
	var got map[string]int
	for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); time.Sleep(5 * time.Millisecond) {
		if got = crlByteSizes(t, registry); len(got) == len(want) {
			break
		}
	}
	for range 20 {
		refresh(t, mon)
		time.Sleep(5 * time.Millisecond)
		got = crlByteSizes(t, registry)
		if !maps.Equal(got, want) {
			t.Fatalf("x509_crl_byte_size = %v, want %v", got, want)
		}
	}
}
