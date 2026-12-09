// Package keystore persists the set of GPG public keys the user has explicitly
// chosen to trust. Trust is deliberately explicit: a key is usable for signed
// verification only after it has been recorded here, which is what makes the
// TierSigned result meaningful rather than trust-on-first-sight-from-anywhere.
package keystore

import (
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/ProtonMail/go-crypto/openpgp"
	"github.com/Taresu/veripkg/internal/pgp"
)

// Store is a directory of trusted public keys, one file per key named by its
// fingerprint.
type Store struct {
	dir string
}

// TrustOptions controls how keys are validated before being recorded as trusted.
type TrustOptions struct {
	ExpectFingerprint string // require this exact full fingerprint in the input
	AllowMulti        bool   // allow importing multiple keys from a single bundle
}

// TrustResult describes a single key processed by TrustWithOptions.
type TrustResult struct {
	Info               pgp.KeyInfo
	RevocationRecorded bool
}

// Open returns a store rooted at dir/keys, creating it if needed.
func Open(dir string) (*Store, error) {
	kdir := filepath.Join(dir, "keys")
	if err := os.MkdirAll(kdir, 0o700); err != nil {
		return nil, fmt.Errorf("creating key store: %w", err)
	}
	return &Store{dir: kdir}, nil
}

// DefaultDir returns the default config directory for veripkg, honoring
// $VERIPKG_CONFIG then $XDG_CONFIG_HOME, falling back to ~/.config/veripkg.
func DefaultDir() string {
	if d := os.Getenv("VERIPKG_CONFIG"); d != "" {
		return d
	}
	if d := os.Getenv("XDG_CONFIG_HOME"); d != "" {
		return filepath.Join(d, "veripkg")
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return ".veripkg"
	}
	return filepath.Join(home, ".config", "veripkg")
}

// Trust records key material (armored or binary, possibly several keys) as
// trusted and returns the fingerprints added.
func (s *Store) Trust(keyData []byte) ([]string, error) {
	results, err := s.TrustWithOptions(keyData, TrustOptions{AllowMulti: true})
	if err != nil {
		return nil, err
	}
	added := make([]string, 0, len(results))
	for _, r := range results {
		added = append(added, r.Info.Fingerprint)
	}
	return added, nil
}

// TrustWithOptions validates key material against opts, rejects revoked or
// expired new keys (while allowing revocation updates for already-trusted
// keys), and records the selected keys atomically.
func (s *Store) TrustWithOptions(keyData []byte, opts TrustOptions) ([]TrustResult, error) {
	entities, err := pgp.ReadKeys(keyData)
	if err != nil {
		return nil, err
	}
	if len(entities) == 0 {
		return nil, fmt.Errorf("no keys found in input")
	}

	var selected []*openpgp.Entity
	if opts.ExpectFingerprint != "" {
		want, err := pgp.ValidateFingerprint(opts.ExpectFingerprint)
		if err != nil {
			return nil, err
		}
		for _, e := range entities {
			if pgp.Fingerprint(e.PrimaryKey.Fingerprint) == want {
				selected = append(selected, e)
				break
			}
		}
		if len(selected) == 0 {
			return nil, fmt.Errorf("expected key %s not found in input", want)
		}
	} else {
		if len(entities) > 1 && !opts.AllowMulti {
			return nil, fmt.Errorf("input contains %d keys; pass --expect-fingerprint <fpr> or --allow-multi to import all", len(entities))
		}
		selected = entities
	}

	now := time.Now()
	results := make([]TrustResult, 0, len(selected))
	for _, e := range selected {
		info := pgp.InspectEntity(e, now)
		if info.Revoked {
			if !s.IsTrusted(info.Fingerprint) {
				return nil, fmt.Errorf("refusing to trust revoked key %s", info.Fingerprint)
			}
			if err := s.writeEntity(info.Fingerprint, e); err != nil {
				return nil, err
			}
			results = append(results, TrustResult{Info: info, RevocationRecorded: true})
			continue
		}
		if info.Expired {
			return nil, fmt.Errorf("refusing to trust expired key %s", info.Fingerprint)
		}
		if err := s.writeEntity(info.Fingerprint, e); err != nil {
			return nil, err
		}
		results = append(results, TrustResult{Info: info})
	}
	return results, nil
}

func (s *Store) writeEntity(fpr string, e *openpgp.Entity) (err error) {
	path := filepath.Join(s.dir, fpr+".asc")
	f, err := os.CreateTemp(s.dir, ".tmp-"+fpr+"-*.asc")
	if err != nil {
		return err
	}
	tmpPath := f.Name()
	defer func() {
		if err != nil {
			_ = os.Remove(tmpPath)
		}
	}()
	if err = f.Chmod(0o600); err != nil {
		_ = f.Close()
		return err
	}
	w, err := armorEncoder(f)
	if err != nil {
		_ = f.Close()
		return err
	}
	if err = e.Serialize(w); err != nil {
		_ = w.Close()
		_ = f.Close()
		return err
	}
	if err = w.Close(); err != nil {
		_ = f.Close()
		return err
	}
	if err = f.Close(); err != nil {
		return err
	}
	return os.Rename(tmpPath, path)
}

// Keyring loads all trusted keys as a single keyring for signature checking.
func (s *Store) Keyring() (pgp.Keyring, error) {
	files, err := s.list()
	if err != nil {
		return nil, err
	}
	var kr pgp.Keyring
	for _, p := range files {
		data, err := os.ReadFile(p)
		if err != nil {
			return nil, err
		}
		el, err := pgp.ReadKeys(data)
		if err != nil {
			return nil, fmt.Errorf("loading %s: %w", filepath.Base(p), err)
		}
		kr = append(kr, el...)
	}
	return kr, nil
}

// IsTrusted reports whether a key with the given fingerprint is recorded.
func (s *Store) IsTrusted(fpr string) bool {
	norm, err := pgp.ValidateFingerprint(fpr)
	if err != nil {
		return false
	}
	_, err = os.Stat(filepath.Join(s.dir, norm+".asc"))
	return err == nil
}

// Remove deletes a trusted key by its full fingerprint.
func (s *Store) Remove(fpr string) error {
	norm, err := pgp.ValidateFingerprint(fpr)
	if err != nil {
		return err
	}
	err = os.Remove(filepath.Join(s.dir, norm+".asc"))
	if os.IsNotExist(err) {
		return fmt.Errorf("key %s is not in the trusted keystore", norm)
	}
	return err
}

// Inspect loads all trusted keys and returns their metadata sorted by fingerprint.
func (s *Store) Inspect() ([]pgp.KeyInfo, error) {
	kr, err := s.Keyring()
	if err != nil {
		return nil, err
	}
	now := time.Now()
	out := make([]pgp.KeyInfo, 0, len(kr))
	for _, e := range kr {
		out = append(out, pgp.InspectEntity(e, now))
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Fingerprint < out[j].Fingerprint })
	return out, nil
}

// Trusted returns the sorted fingerprints of all trusted keys.
func (s *Store) Trusted() ([]string, error) {
	files, err := s.list()
	if err != nil {
		return nil, err
	}
	out := make([]string, 0, len(files))
	for _, p := range files {
		out = append(out, strings.TrimSuffix(filepath.Base(p), ".asc"))
	}
	sort.Strings(out)
	return out, nil
}

func (s *Store) list() ([]string, error) {
	return filepath.Glob(filepath.Join(s.dir, "*.asc"))
}
