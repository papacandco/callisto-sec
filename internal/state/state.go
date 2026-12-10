// Package state persists what the agent applied (/var/lib/callisto-sec/state.json):
// each block with the signed command that ordered it, so it can be put back
// after a reboot with its signature checked again, and the journal of
// commands already seen, so a redelivered command reports its stored
// outcome instead of being applied twice.
package state

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net/netip"
	"os"
	"path/filepath"
	"time"

	"github.com/google/uuid"
)

// Block is one applied block_ip command.
type Block struct {
	IP        netip.Addr      `json:"ip"`
	Until     time.Time       `json:"until"`
	Payload   json.RawMessage `json:"payload"`
	Signature string          `json:"signature"`
	Kid       string          `json:"kid"`
	// Reported is set once secd accepted the result. Reconciliation only
	// removes reported blocks: an unreported one is not yet in the server's
	// list of active blocks.
	Reported bool `json:"reported"`
}

// Seen is the outcome reported for one command, kept until its expiry plus
// one hour.
type Seen struct {
	Until    time.Time `json:"until"`
	Status   string    `json:"status"`
	ExitCode int       `json:"exit_code"`
	Output   string    `json:"output"`
}

// State is the content of state.json.
type State struct {
	HostID uuid.UUID `json:"host_id"`
	// OrganizationID is the organization pinned at enrolment (credential
	// file); a state of another organization is discarded at start.
	OrganizationID uuid.UUID           `json:"organization_id"`
	Blocks         map[uuid.UUID]Block `json:"blocks"`
	Seen           map[uuid.UUID]Seen  `json:"seen"`
}

// SeenMargin is how long a Seen entry outlives its command's expiry.
const SeenMargin = time.Hour

// ErrCorrupt is returned with an empty State when state.json cannot be read
// or parsed. The caller logs it and continues.
var ErrCorrupt = errors.New("state: unreadable state file, starting empty")

// New returns an empty State for hostID.
func New(hostID uuid.UUID) State {
	return State{HostID: hostID, Blocks: map[uuid.UUID]Block{}, Seen: map[uuid.UUID]Seen{}}
}

// Load reads path. Absent → empty State, nil. Unreadable or malformed →
// empty State, ErrCorrupt.
func Load(path string) (State, error) {
	raw, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return New(uuid.Nil), nil
	}
	if err != nil {
		return New(uuid.Nil), fmt.Errorf("%w: %v", ErrCorrupt, err)
	}
	var s State
	if err := json.Unmarshal(raw, &s); err != nil {
		return New(uuid.Nil), fmt.Errorf("%w: %v", ErrCorrupt, err)
	}
	if s.Blocks == nil && s.Seen == nil && s.HostID == uuid.Nil {
		// "null", "{}" or a truncation that still parses: nothing usable.
		return New(uuid.Nil), ErrCorrupt
	}
	if s.Blocks == nil {
		s.Blocks = map[uuid.UUID]Block{}
	}
	if s.Seen == nil {
		s.Seen = map[uuid.UUID]Seen{}
	}
	return s, nil
}

// Save writes the state atomically: a 0600 temporary file in the same
// directory, fsync, rename, then fsync of the directory.
func (s State) Save(path string) error { return s.SaveOwned(path, -1, -1) }

// SaveOwned is Save for a caller running as root on behalf of the service
// user: the temporary file is given to uid:gid through its descriptor
// (fchown) before the rename, so nothing is ever chowned by path in a
// directory the service user can write to. The rename replaces whatever
// sits at path, a planted symlink included, without following it.
// uid < 0 keeps the owner.
func (s State) SaveOwned(path string, uid, gid int) error {
	raw, err := json.Marshal(s)
	if err != nil {
		return err
	}
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, ".state-*.tmp")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	done := false
	defer func() {
		if !done {
			_ = tmp.Close()
			_ = os.Remove(tmpName)
		}
	}()
	if err := tmp.Chmod(0o600); err != nil {
		return err
	}
	if uid >= 0 {
		if err := tmp.Chown(uid, gid); err != nil {
			return err
		}
	}
	if _, err := tmp.Write(raw); err != nil {
		return err
	}
	if err := tmp.Sync(); err != nil {
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, path); err != nil {
		return err
	}
	done = true
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}

// Prune drops the blocks whose time is over and the Seen entries whose
// Until + SeenMargin has passed.
func (s *State) Prune(now time.Time) {
	for id, b := range s.Blocks {
		if !now.Before(b.Until) {
			delete(s.Blocks, id)
		}
	}
	for id, e := range s.Seen {
		if !now.Before(e.Until.Add(SeenMargin)) {
			delete(s.Seen, id)
		}
	}
}
