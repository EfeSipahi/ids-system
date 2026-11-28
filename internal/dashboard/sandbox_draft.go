package dashboard

// The configuration a mix runs on when it is not the one on disk: with
// the pending changes for every application (X2).

import (
	"net/http"

	"github.com/EfeSipahi/ids-system/internal/config"
)

// sandboxDraft is a rule written only in a mix (X2, stage 5).
type sandboxDraft struct {
	ID   int    `json:"id"`
	Text string `json:"text"`
}

// checkDrafts checks a mix's drafts.
func (s *Server) checkDrafts(m *sandboxMix) error {
	if len(m.Drafts) > 0 {
		return sandboxErr(http.StatusBadRequest, "draft rules are not built yet")
	}
	return nil
}

// mixProduct builds the configuration a mix runs on when it is not the
// one on disk, or returns nil.
func (s *Server) mixProduct(mix sandboxMix, ms *mixSets) (*config.Product, error) {
	if !mix.Pending {
		return nil, nil
	}
	if s.control.path == "" {
		return nil, sandboxErr(http.StatusConflict, "%v", errNoConfig)
	}
	list, err := s.control.pending("global")
	if err != nil {
		return nil, sandboxErr(http.StatusInternalServerError, "the pending changes can't be read: %v", err)
	}
	if len(list) == 0 {
		ms.notes = append(ms.notes, "there are no pending changes for every application; the mix runs on the configuration as it is")
		return nil, nil
	}
	b, err := s.control.build("global", list)
	if err != nil {
		return nil, sandboxErr(http.StatusUnprocessableEntity, "the pending changes for every application can't be built: %v", err)
	}
	return b.product, nil
}
