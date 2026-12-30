// SPDX-License-Identifier: Apache-2.0

package client

import (
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"runtime"

	leasev1 "github.com/mimirsoft/leasehold/gen/leasehold/v1alpha"
	"github.com/mimirsoft/leasehold/pkg/sigdoc"
)

// StateOff as Config.StateDir disables the state cache.
const StateOff = "off"

// maxStateFile bounds what is read back: a token and a certificate.
const maxStateFile = 4*sigdoc.MaxPayload + 4096

var keyIDPattern = regexp.MustCompile(`^[A-Za-z0-9_-]{1,64}$`)

// stateCache keeps, per server instance key, the last lease token the server issued
// and the session certificate that signed it (design §7 step 6). They are presented as
// evidence with the next checkout to a server with that instance key, which is how a
// clone or a restored database gets caught (§8.2). Keying by instance key matters:
// a clone has the same one, so the token from the original reaches it.
type stateCache struct{ dir string } // empty: disabled

// stateDir resolves Config.StateDir.
func stateDir(cfg Config) string {
	switch cfg.StateDir {
	case StateOff:
		return ""
	case "":
	default:
		return cfg.StateDir
	}
	base := os.Getenv("XDG_STATE_HOME")
	if base == "" || !filepath.IsAbs(base) {
		if runtime.GOOS == "windows" {
			base, _ = os.UserCacheDir() // %LocalAppData%
		} else if home, err := os.UserHomeDir(); err == nil {
			base = filepath.Join(home, ".local", "state")
		}
	}
	if base == "" {
		return ""
	}
	return filepath.Join(base, "leasehold", cfg.Vendor)
}

type stateDoc struct {
	Payload   []byte `json:"payload"`
	Alg       string `json:"alg"`
	KeyID     string `json:"key_id"`
	Signature []byte `json:"signature"`
}

type stateFile struct {
	InstanceKeyID string   `json:"instance_key_id"`
	Token         stateDoc `json:"token"`
	Certificate   stateDoc `json:"certificate"`
}

func (s *stateCache) path(instanceKeyID string) (string, bool) {
	if s.dir == "" || !keyIDPattern.MatchString(instanceKeyID) {
		return "", false
	}
	return filepath.Join(s.dir, "evidence-"+instanceKeyID+".json"), true
}

// load returns the evidence for a server, or nils. A missing or damaged file is no
// evidence; the server verifies whatever is presented anyway.
func (s *stateCache) load(instanceKeyID string) (token, cert *leasev1.SignedDocument) {
	p, ok := s.path(instanceKeyID)
	if !ok {
		return nil, nil
	}
	f, err := os.Open(p) //nolint:gosec // our own state directory
	if err != nil {
		return nil, nil
	}
	defer f.Close() //nolint:errcheck // read-only
	var sf stateFile
	if err := json.NewDecoder(io.LimitReader(f, maxStateFile)).Decode(&sf); err != nil || sf.InstanceKeyID != instanceKeyID {
		return nil, nil
	}
	pb := func(d stateDoc) *leasev1.SignedDocument {
		return &leasev1.SignedDocument{Payload: d.Payload, Alg: d.Alg, KeyId: d.KeyID, Signature: d.Signature}
	}
	return pb(sf.Token), pb(sf.Certificate)
}

// save replaces the evidence for a server atomically, readable by this user only.
func (s *stateCache) save(instanceKeyID string, token, cert *sigdoc.Document) error {
	p, ok := s.path(instanceKeyID)
	if !ok {
		return nil
	}
	conv := func(d *sigdoc.Document) stateDoc {
		return stateDoc{Payload: d.Payload, Alg: d.Alg, KeyID: d.KeyID, Signature: d.Signature}
	}
	data, err := json.Marshal(stateFile{InstanceKeyID: instanceKeyID, Token: conv(token), Certificate: conv(cert)})
	if err != nil {
		return err
	}
	if err := os.MkdirAll(s.dir, 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(s.dir, ".evidence-*") // mode 0600
	if err != nil {
		return err
	}
	_, werr := tmp.Write(data)
	if cerr := tmp.Close(); werr == nil {
		werr = cerr
	}
	if werr == nil {
		werr = os.Rename(tmp.Name(), p)
	}
	if werr != nil {
		return errors.Join(werr, os.Remove(tmp.Name()))
	}
	return nil
}
