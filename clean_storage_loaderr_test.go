package certmagic

import (
	"io/fs"
	"testing"
	"time"
)

// caddy-storage-redis reports every Redis error (a read or pool timeout, a
// refused connection, a cancelled context) as fs.ErrNotExist, so "does not
// exist" from Load is not proof that a value is gone. A certificate whose
// reads fail that way must stay, whole, however often the reads fail.
func TestCleanStorageKeepsValidCertWhoseReadsFailAsNotExist(t *testing.T) {
	s := newIndexedStorage()
	storeSite(t, s, "valid.example", certExpiringAt(t, "valid.example", time.Now().Add(60*24*time.Hour)))
	crt, key, meta := siteKeys("valid.example")
	for _, k := range []string{crt, key, meta} {
		s.loadErr[k] = fs.ErrNotExist
	}

	logger, _ := cleanTestLogger()
	runClean(t, s, logger)

	assertSitePresent(t, s, "valid.example", "its reads failed as not-exist while its values were stored")
}
