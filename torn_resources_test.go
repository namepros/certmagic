package certmagic

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"math/big"
	"testing"
	"time"
)

// failingLoadStorage reports every key as present but fails all loads, which
// is what a storage backend looks like during a read outage.
type failingLoadStorage struct {
	Storage
	loadErr error
}

func (f failingLoadStorage) Exists(ctx context.Context, key string) bool { return true }
func (f failingLoadStorage) Load(ctx context.Context, key string) ([]byte, error) {
	return nil, f.loadErr
}

func tornTestConfig(t *testing.T, s Storage) *Config {
	t.Helper()
	cfg := New(NewCache(CacheOptions{
		GetConfigForCert: func(Certificate) (*Config, error) { return new(Config), nil },
	}), Config{Storage: s})
	t.Cleanup(cfg.certCache.Stop)
	return cfg
}

// The safety property this whole change rests on: when reads fail, resources
// must be left alone. Treating them as torn during a read outage would
// stampede the CA and delete healthy state.
func TestReadFailureIsNotTreatedAsTorn(t *testing.T) {
	cfg := tornTestConfig(t, failingLoadStorage{
		Storage: &FileStorage{Path: t.TempDir()},
		loadErr: errors.New("connection refused"),
	})

	if cfg.certResourcesAreTorn(context.Background(), "test-ca", "example.com", "cert", "key") {
		t.Fatal("a read failure was reported as a torn pair; during an outage this would delete healthy certificates")
	}
}

// A matched pair must survive untouched.
func TestMatchedPairIsNotTorn(t *testing.T) {
	ctx := context.Background()
	storage := &FileStorage{Path: t.TempDir()}
	cfg := tornTestConfig(t, storage)

	certPEM, keyPEM := testCertAndKey(t)
	certKey := StorageKeys.SiteCert("test-ca", "example.com")
	keyKey := StorageKeys.SitePrivateKey("test-ca", "example.com")
	mustStore(t, storage, certKey, certPEM)
	mustStore(t, storage, keyKey, keyPEM)

	if cfg.certResourcesAreTorn(ctx, "test-ca", "example.com", certKey, keyKey) {
		t.Fatal("a matching pair was reported as torn")
	}
	if !storage.Exists(ctx, certKey) {
		t.Error("a matching pair was deleted")
	}
}

// A proven mismatch is cleared so the name can be obtained again.
func TestProvenMismatchIsClearedSoObtainCanProceed(t *testing.T) {
	ctx := context.Background()
	storage := &FileStorage{Path: t.TempDir()}
	cfg := tornTestConfig(t, storage)

	certPEM, _ := testCertAndKey(t)
	_, otherKeyPEM := testCertAndKey(t)

	certKey := StorageKeys.SiteCert("test-ca", "example.com")
	keyKey := StorageKeys.SitePrivateKey("test-ca", "example.com")
	metaKey := StorageKeys.SiteMeta("test-ca", "example.com")
	mustStore(t, storage, certKey, certPEM)
	mustStore(t, storage, keyKey, otherKeyPEM)
	mustStore(t, storage, metaKey, []byte("{}"))

	if !cfg.certResourcesAreTorn(ctx, "test-ca", "example.com", certKey, keyKey) {
		t.Fatal("a proven mismatch was not detected")
	}
	if storage.Exists(ctx, certKey) || storage.Exists(ctx, keyKey) || storage.Exists(ctx, metaKey) {
		t.Error("the mismatched triple was not cleared; the name stays permanently dark")
	}
}

// The short-circuit is the thing that actually strands a name, so assert on it
// rather than only on the helper.
func TestObtainDoesNotShortCircuitOnTornResources(t *testing.T) {
	ctx := context.Background()
	storage := &FileStorage{Path: t.TempDir()}
	cfg := tornTestConfig(t, storage)

	certPEM, _ := testCertAndKey(t)
	_, otherKeyPEM := testCertAndKey(t)
	mustStore(t, storage, StorageKeys.SiteCert("test-ca", "example.com"), certPEM)
	mustStore(t, storage, StorageKeys.SitePrivateKey("test-ca", "example.com"), otherKeyPEM)
	mustStore(t, storage, StorageKeys.SiteMeta("test-ca", "example.com"), []byte("{}"))

	if cfg.storageHasCertResources(ctx, &testIssuer{}, "example.com") {
		t.Fatal("obtain would short-circuit on an unusable triple, stranding the name forever")
	}
}

type testIssuer struct{}

func (testIssuer) IssuerKey() string { return "test-ca" }
func (testIssuer) Issue(context.Context, *x509.CertificateRequest) (*IssuedCertificate, error) {
	return nil, errors.New("not used")
}

func mustStore(t *testing.T, s Storage, key string, val []byte) {
	t.Helper()
	if err := s.Store(context.Background(), key, val); err != nil {
		t.Fatalf("store %s: %v", key, err)
	}
}

func testCertAndKey(t *testing.T) (certPEM, keyPEM []byte) {
	t.Helper()

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "example.com"},
		DNSNames:     []string{"example.com"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("create cert: %v", err)
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatalf("marshal key: %v", err)
	}

	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
}
