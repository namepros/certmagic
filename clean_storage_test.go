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

// assertStaleSiteListed checks that a site planted with plantStaleSite still
// lists its three members: the cleaner removes nothing it could not load.
func assertStaleSiteListed(t *testing.T, s *indexedStorage, name, why string) {
	t.Helper()
	crt, key, meta := siteKeys(name)
	for _, k := range []string{crt, key, meta} {
		if !s.listed(k) {
			t.Errorf("%s: %s is no longer listed (%s)", name, k, why)
		}
	}
	if !s.listed(path.Dir(crt)) {
		t.Errorf("%s: its folder is no longer listed under the issuer (%s)", name, why)
	}
}

func onlySummary(t *testing.T, logs *observer.ObservedLogs) observer.LoggedEntry {
	t.Helper()
	summary := logs.FilterMessage("expired certificate cleaning finished").All()
	if len(summary) != 1 {
		t.Fatalf("want one summary line per pass, got %d", len(summary))
	}
	return summary[0]
}

// A folder that lists a .crt whose value is gone used to end the whole pass,
// so nothing after it was ever cleaned. The entry is skipped and counted, left
// exactly as it is, and the walk goes on: only certificates past the grace
// period are removed.
func TestCleanStorageSkipsListedCertWhoseValueIsGone(t *testing.T) {
	s := newIndexedStorage()
	now := time.Now()

	plantStaleSite(s, "stale.example")
	storeSite(t, s, "expired.example", certExpiringAt(t, "expired.example", now.Add(-30*24*time.Hour)))
	storeSite(t, s, "valid.example", certExpiringAt(t, "valid.example", now.Add(30*24*time.Hour)))
	storeSite(t, s, "grace.example", certExpiringAt(t, "grace.example", now.Add(-10*24*time.Hour)))

	logger, logs := cleanTestLogger()
	runClean(t, s, logger)

	assertStaleSiteListed(t, s, "stale.example", "a load error never removes anything")
	assertSiteGone(t, s, "expired.example", "expired 30 days ago, past the 14-day grace")
	assertSitePresent(t, s, "valid.example", "not expired")
	assertSitePresent(t, s, "grace.example", "expired 10 days ago, inside the grace")

	if !s.Exists(context.Background(), "last_clean.json") {
		t.Error("last_clean.json was not written")
	}

	summary := onlySummary(t, logs)
	if summary.Level != zapcore.WarnLevel {
		t.Errorf("a pass that skipped an entry logs its summary at %v, want warn", summary.Level)
	}
	fields := summary.ContextMap()
	want := map[string]int64{
		"sites":           4,
		"certs_checked":   3,
		"expired_deleted": 1,
		"skipped":         1,
		"delete_errors":   0,
	}
	for k, v := range want {
		if got, ok := fields[k].(int64); !ok || got != v {
			t.Errorf("summary %s = %v, want %d", k, fields[k], v)
		}
	}
	if fields["complete"] != true {
		t.Errorf("summary complete = %v, want true", fields["complete"])
	}
	if _, ok := fields["stale_members_removed"]; ok {
		t.Error("the summary reports stale member removal, which the cleaner must not do")
	}
}

// A value that does not decode or parse, and a load that fails, are skipped and
// left exactly as they are, and the walk goes on to the certificates after
// them.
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
	assertSitePresent(t, s, "timeout.example", "load failed; skipped, never removed")
	assertSiteGone(t, s, "expired.example", "expired past the grace, after three bad entries")

	summary := onlySummary(t, logs)
	if summary.Level != zapcore.WarnLevel {
		t.Errorf("a pass that skipped entries logs its summary at %v, want warn", summary.Level)
	}
	if got := summary.ContextMap()["skipped"]; got != int64(3) {
		t.Errorf("summary skipped = %v, want 3", got)
	}
}

// caddy-storage-redis returns fs.ErrNotExist for any failed read, a timeout
// included, because it tests the reply's data before its error. "Does not
// exist" from Load is therefore no proof of anything: a valid certificate whose
// loads fail that way must keep every value and every listing.
func TestCleanStorageNeverRemovesAnythingWhenLoadSaysNotExist(t *testing.T) {
	s := newIndexedStorage()
	now := time.Now()

	storeSite(t, s, "valid.example", certExpiringAt(t, "valid.example", now.Add(60*24*time.Hour)))
	crt, key, meta := siteKeys("valid.example")
	for _, k := range []string{crt, key, meta} {
		s.loadErr[k] = fs.ErrNotExist
	}
	storeSite(t, s, "expired.example", certExpiringAt(t, "expired.example", now.Add(-30*24*time.Hour)))

	logger, logs := cleanTestLogger()
	runClean(t, s, logger)

	assertSitePresent(t, s, "valid.example", "its loads failed as not-exist, but its values are there")
	assertSiteGone(t, s, "expired.example", "expired past the grace, after the entry that failed to load")

	fields := onlySummary(t, logs).ContextMap()
	if got := fields["skipped"]; got != int64(1) {
		t.Errorf("summary skipped = %v, want 1", got)
	}
	if got := fields["expired_deleted"]; got != int64(1) {
		t.Errorf("summary expired_deleted = %v, want 1", got)
	}
}
