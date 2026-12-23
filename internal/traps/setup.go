package traps

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/EleuchAhmed/leurre/internal/keys"
	"github.com/EleuchAhmed/leurre/internal/match"
)

// Setup is what the daemon needs at start: the registry and the values to
// fingerprint. Values live only in Match, which goes to match.NewSet.
type Setup struct {
	Registry Registry
	Match    []match.Trap
	Created  bool   // a new registry was created at this start
	ValueKey []byte // trap-value subkey, for Render
}

// Ensure loads the registry from dataDir, or creates one trap per kind with
// planned placements under home when there is none (or when it cannot be
// decrypted: the master key changed, D26). It derives the trap values from
// the master key. Nothing outside dataDir is written.
func Ensure(ctx context.Context, m *keys.Master, dataDir, home string, logger *slog.Logger) (Setup, error) {
	regKey, err := m.Subkey(keys.LabelRegistry)
	if err != nil {
		return Setup{}, err
	}
	genKey, err := m.Subkey(keys.LabelTrapValues)
	if err != nil {
		return Setup{}, err
	}
	reg, ok, err := LoadRegistry(ctx, dataDir, regKey)
	switch {
	case errors.Is(err, ErrCorrupt):
		logger.WarnContext(ctx, "traps: the trap registry cannot be decrypted (master key changed?); creating new traps, old trap files no longer match")
		ok = false
	case err != nil:
		return Setup{}, err
	}
	created := false
	if !ok {
		if reg, err = newRegistry(ctx, home); err != nil {
			return Setup{}, err
		}
		// The data directory may not exist yet when the master key is in
		// the keyring (only the key-file fallback creates it).
		if err := keys.EnsureDir(dataDir); err != nil {
			return Setup{}, fmt.Errorf("traps: %w", err)
		}
		if err := SaveRegistry(ctx, dataDir, regKey, reg); err != nil {
			return Setup{}, err
		}
		created = true
	}
	var all []match.Trap
	for _, t := range reg.Traps {
		mt, err := MatchTraps(genKey, t.ID, t.Kind)
		if err != nil {
			return Setup{}, fmt.Errorf("trap %s: %w", t.ID, err)
		}
		all = append(all, mt...)
	}
	return Setup{Registry: reg, Match: all, Created: created, ValueKey: genKey}, nil
}

// newRegistry creates one trap per kind, placed in one decoy directory.
func newRegistry(ctx context.Context, home string) (Registry, error) {
	places, err := PlanPlacements(ctx, home, Kinds)
	if err != nil {
		return Registry{}, err
	}
	now := time.Now().UTC().Truncate(time.Second)
	reg := Registry{Version: registryVersion}
	for _, k := range Kinds {
		id, err := NewID()
		if err != nil {
			return Registry{}, err
		}
		reg.Traps = append(reg.Traps, Trap{ID: id, Kind: k, Placement: places[k], Created: now})
	}
	return reg, nil
}

// Replan moves every trap to a new decoy directory. IDs, hence values, stay.
func (r *Registry) Replan(ctx context.Context, home string) error {
	kinds := make([]Kind, 0, len(r.Traps))
	for _, t := range r.Traps {
		kinds = append(kinds, t.Kind)
	}
	places, err := PlanPlacements(ctx, home, kinds)
	if err != nil {
		return err
	}
	for i := range r.Traps {
		r.Traps[i].Placement = places[r.Traps[i].Kind]
	}
	return nil
}
