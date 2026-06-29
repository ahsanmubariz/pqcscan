// package scanner defines the Module interface and the registry that
// scanning modules implement and register with.
package scanner

import (
	"context"

	"github.com/pqc-assessment/pqcscan/pkg/config"
	"github.com/pqc-assessment/pqcscan/pkg/model"
	"github.com/pqc-assessment/pqcscan/pkg/target"
)

// Module is the contract every scanning module must satisfy. The
// orchestrator discovers modules through the registry and dispatches
// work to them via this interface.
type Module interface {
	// Name returns the unique module name (e.g. "fs", "tls", "source").
	Name() string

	// TargetKinds returns the kinds of targets this module can scan.
	TargetKinds() []target.Kind

	// Scan executes the module against target t, using module-specific
	// configuration cfg. Returned findings are appended to the
	// orchestrator's ScanResult.
	Scan(ctx context.Context, cfg config.Module, t target.Target) ([]model.Finding, error)
}
