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
	"io/fs"
	"math/big"
	"path"
	"strings"
	"sync"
	"testing"
	"time"

	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"
	"go.uber.org/zap/zaptest/observer"
)

// indexedStorage models a backend that keeps each folder's listing apart from
// the values, as caddy-storage-redis does with one sorted set per folder. A
// folder can therefore list a file whose value is gone, which FileStorage
// cannot represent. Members are listed in insertion order, like a sorted set
// scored by write time.
type indexedStorage struct {
	mu      sync.Mutex
	values  map[string][]byte
	dirs    map[string][]string // folder -> members; a folder member ends in "/"
	loadErr map[string]error
	onLoad  func(key string)
}

func newIndexedStorage() *indexedStorage {
	return &indexedStorage{values: map[string][]byte{}, dirs: map[string][]string{}, loadErr: map[string]error{}}
}

func (s *indexedStorage) addMember(key string, isDir bool) {
	dir, base := path.Dir(key), path.Base(key)
	if dir == "." {
		return
	}
	if isDir {
		base += "/"
	}
	for _, m := range s.dirs[dir] {
		if m == base {
			return
		}
	}
	s.dirs[dir] = append(s.dirs[dir], base)
	s.addMember(dir, true)
}

func (s *indexedStorage) removeMember(key string, isDir bool) {
	dir, base := path.Dir(key), path.Base(key)
	if dir == "." {
		return
	}
	if isDir {
		base += "/"
	}
	members := s.dirs[dir]
	for i, m := range members {
		if m == base {
			s.dirs[dir] = append(members[:i:i], members[i+1:]...)
			break
		}
	}
	if len(s.dirs[dir]) == 0 {
		delete(s.dirs, dir)
		s.removeMember(dir, true)
	}
}

// plantStale lists key in its folder without storing a value, the state a
// delete of the value alone (or a write whose value never landed) leaves.
func (s *indexedStorage) plantStale(key string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.addMember(key, false)
}

func (s *indexedStorage) Store(_ context.Context, key string, value []byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.addMember(key, false)
	s.values[key] = value
	return nil
}

func (s *indexedStorage) Load(_ context.Context, key string) ([]byte, error) {
	if s.onLoad != nil {
		s.onLoad(key)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.loadErr[key]; err != nil {
		return nil, err
	}
	v, ok := s.values[key]
	if !ok {
		return nil, fs.ErrNotExist
	}
	return v, nil
}

func (s *indexedStorage) Delete(_ context.Context, key string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.removeMember(key, false)
	delete(s.values, key)
	return nil
}

func (s *indexedStorage) Exists(_ context.Context, key string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, ok := s.values[key]
	return ok
}

func (s *indexedStorage) List(_ context.Context, dir string, _ bool) ([]string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []string
	for _, m := range s.dirs[dir] {
		out = append(out, path.Join(dir, strings.TrimSuffix(m, "/")))
	}
	return out, nil
}

func (s *indexedStorage) Stat(_ context.Context, key string) (KeyInfo, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	v, ok := s.values[key]
	if !ok {
		return KeyInfo{}, fs.ErrNotExist
	}
	return KeyInfo{Key: key, Size: int64(len(v)), IsTerminal: true}, nil
}

func (s *indexedStorage) Lock(context.Context, string) error   { return nil }
func (s *indexedStorage) Unlock(context.Context, string) error { return nil }

func (s *indexedStorage) listed(key string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, m := range s.dirs[path.Dir(key)] {
		if m == path.Base(key) || m == path.Base(key)+"/" {
			return true
		}
	}
	return false
}

func certExpiringAt(t *testing.T, name string, notAfter time.Time) []byte {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: name},
		DNSNames:     []string{name},
		NotBefore:    notAfter.Add(-90 * 24 * time.Hour),
		NotAfter:     notAfter,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("create cert: %v", err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

const cleanTestIssuer = "acme-test"

func siteKeys(name string) (crt, key, meta string) {
	return StorageKeys.SiteCert(cleanTestIssuer, name),
		StorageKeys.SitePrivateKey(cleanTestIssuer, name),
		StorageKeys.SiteMeta(cleanTestIssuer, name)
}

func storeSite(t *testing.T, s *indexedStorage, name string, crtPEM []byte) {
	t.Helper()
	crt, key, meta := siteKeys(name)
	mustStore(t, s, key, []byte("key"))
	mustStore(t, s, crt, crtPEM)
	mustStore(t, s, meta, []byte("{}"))
}

func plantStaleSite(s *indexedStorage, name string) {
	crt, key, meta := siteKeys(name)
	s.plantStale(key)
	s.plantStale(crt)
	s.plantStale(meta)
}

func cleanTestLogger() (*zap.Logger, *observer.ObservedLogs) {
	core, logs := observer.New(zapcore.DebugLevel)
	return zap.New(core), logs
}

func runClean(t *testing.T, s Storage, logger *zap.Logger) {
	t.Helper()
	err := CleanStorage(context.Background(), s, CleanStorageOptions{
		Logger:                 logger,
		ExpiredCerts:           true,
		ExpiredCertGracePeriod: 14 * 24 * time.Hour,
	})
	if err != nil {
		t.Fatalf("CleanStorage: %v", err)
	}
}

func assertSitePresent(t *testing.T, s *indexedStorage, name, why string) {
	t.Helper()
	crt, key, meta := siteKeys(name)
	for _, k := range []string{crt, key, meta} {
		if !s.Exists(context.Background(), k) || !s.listed(k) {
			t.Errorf("%s: %s was removed (%s)", name, k, why)
		}
	}
}

func assertSiteGone(t *testing.T, s *indexedStorage, name, why string) {
	t.Helper()
	crt, key, meta := siteKeys(name)
	for _, k := range []string{crt, key, meta} {
		if s.Exists(context.Background(), k) || s.listed(k) {
			t.Errorf("%s: %s is still stored or listed (%s)", name, k, why)
		}
	}
	if s.listed(path.Dir(crt)) {
		t.Errorf("%s: its folder is still listed under the issuer (%s)", name, why)
	}
}

// A folder that lists a .crt whose value is gone used to end the whole pass,
// so nothing after it was ever cleaned. The stale members go, the walk goes on,
// and only certificates past the grace period are removed.
func TestCleanStorageContinuesPastStaleCertMember(t *testing.T) {
	s := newIndexedStorage()
	now := time.Now()

	plantStaleSite(s, "stale.example")
	storeSite(t, s, "expired.example", certExpiringAt(t, "expired.example", now.Add(-30*24*time.Hour)))
	storeSite(t, s, "valid.example", certExpiringAt(t, "valid.example", now.Add(30*24*time.Hour)))
	storeSite(t, s, "grace.example", certExpiringAt(t, "grace.example", now.Add(-10*24*time.Hour)))

	logger, logs := cleanTestLogger()
	runClean(t, s, logger)

	assertSiteGone(t, s, "stale.example", "every member was stale")
	assertSiteGone(t, s, "expired.example", "expired 30 days ago, past the 14-day grace")
	assertSitePresent(t, s, "valid.example", "not expired")
	assertSitePresent(t, s, "grace.example", "expired 10 days ago, inside the grace")

	if !s.Exists(context.Background(), "last_clean.json") {
		t.Error("last_clean.json was not written")
	}

	summary := logs.FilterMessage("expired certificate cleaning finished").All()
	if len(summary) != 1 {
		t.Fatalf("want one summary line per pass, got %d", len(summary))
	}
	fields := summary[0].ContextMap()
	want := map[string]int64{
		"sites":                 4,
		"certs_checked":         3,
		"expired_deleted":       1,
		"skipped":               0,
		"delete_errors":         0,
		"stale_members_removed": 3,
	}
	for k, v := range want {
		if got, ok := fields[k].(int64); !ok || got != v {
			t.Errorf("summary %s = %v, want %d", k, fields[k], v)
		}
	}
	if fields["complete"] != true {
		t.Errorf("summary complete = %v, want true", fields["complete"])
	}
}

// Only a load that says the value does not exist makes a member stale. Any
// other failure, and a value that does not decode or parse, is skipped and
// left exactly as it is, and the walk goes on to the certificates after it.
func TestCleanStorageSkipsUnreadableCertsWithoutRemovingThem(t *testing.T) {
	s := newIndexedStorage()
	now := time.Now()

	storeSite(t, s, "notpem.example", []byte("not a certificate"))
	storeSite(t, s, "badder.example", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: []byte("garbage")}))
	storeSite(t, s, "timeout.example", certExpiringAt(t, "timeout.example", now.Add(-30*24*time.Hour)))
	timeoutCrt, _, _ := siteKeys("timeout.example")
	s.loadErr[timeoutCrt] = errors.New("i/o timeout")
	storeSite(t, s, "expired.example", certExpiringAt(t, "expired.example", now.Add(-30*24*time.Hour)))

	logger, logs := cleanTestLogger()
	runClean(t, s, logger)

	assertSitePresent(t, s, "notpem.example", "does not decode; skipped, never removed")
	assertSitePresent(t, s, "badder.example", "does not parse; skipped, never removed")
	assertSitePresent(t, s, "timeout.example", "load failed for another reason; skipped, never removed")
	assertSiteGone(t, s, "expired.example", "expired past the grace, after three bad entries")

	summary := logs.FilterMessage("expired certificate cleaning finished").All()
	if len(summary) != 1 {
		t.Fatalf("want one summary line per pass, got %d", len(summary))
	}
	if summary[0].Level != zapcore.WarnLevel {
		t.Errorf("a pass that skipped entries logs its summary at %v, want warn", summary[0].Level)
	}
	fields := summary[0].ContextMap()
	if got := fields["skipped"]; got != int64(3) {
		t.Errorf("summary skipped = %v, want 3", got)
	}
	if got := fields["stale_members_removed"]; got != int64(0) {
		t.Errorf("summary stale_members_removed = %v, want 0", got)
	}
}

// A certificate being written when the walk reads it can look stale for an
// instant: the folder lists it before its value lands. A member is dropped
// only if it is still missing when checked again after the walk.
func TestCleanStorageKeepsCertThatLandsDuringThePass(t *testing.T) {
	s := newIndexedStorage()
	plantStaleSite(s, "landing.example")
	crt, key, meta := siteKeys("landing.example")
	certPEM := certExpiringAt(t, "landing.example", time.Now().Add(60*24*time.Hour))

	// The walk's load of the .crt sees nothing; the write lands before the
	// re-check reads it again.
	loads := 0
	s.onLoad = func(k string) {
		if k == crt {
			loads++
			if loads == 2 {
				_ = s.Store(context.Background(), key, []byte("key"))
				_ = s.Store(context.Background(), crt, certPEM)
				_ = s.Store(context.Background(), meta, []byte("{}"))
			}
		}
	}

	logger, logs := cleanTestLogger()
	runClean(t, s, logger)

	assertSitePresent(t, s, "landing.example", "its value landed before the re-check")
	summary := logs.FilterMessage("expired certificate cleaning finished").All()
	if len(summary) != 1 {
		t.Fatalf("want one summary line per pass, got %d", len(summary))
	}
	if got := summary[0].ContextMap()["stale_members_removed"]; got != int64(0) {
		t.Errorf("summary stale_members_removed = %v, want 0", got)
	}
}
