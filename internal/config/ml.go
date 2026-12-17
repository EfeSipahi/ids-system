package config

import (
	"github.com/EfeSipahi/ids-system/internal/ml"
	// The engines that run model packages register themselves; every
	// program that loads a configuration can then open its model.
	_ "github.com/EfeSipahi/ids-system/internal/ml/ngramlr"
)

// OpenML opens the policy's ML layer: its model and try packages from the
// models folder, each checked against its vectors (docs/ml/build-plan-ml-layer.md,
// section 7). It returns nil without an ml section.
func (p *Product) OpenML() (*ml.Layer, error) {
	if p.ML == nil {
		return nil, nil
	}
	return ml.NewLayer(p.ModelsDir, p.ML)
}
