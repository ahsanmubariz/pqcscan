// Package target defines the kinds of scan targets and the Target struct
// that every module receives when invoked.
package target

import "fmt"

// Kind enumerates the kinds of targets a module can scan.
type Kind int

const (
	Host Kind = iota
	Repo
	Filesystem
	Document
)

// String returns the human-readable name of a Kind.
func (k Kind) String() string {
	switch k {
	case Host:
		return "host"
	case Repo:
		return "repo"
	case Filesystem:
		return "filesystem"
	case Document:
		return "document"
	default:
		return fmt.Sprintf("unknown(%d)", int(k))
	}
}

// Target is the value object passed to every module's Scan method.
// It carries the kind plus enough metadata for the module to locate
// and interpret the target.
type Target struct {
	Kind     Kind
	Location string // e.g. host:port, file path, repo URL
	Metadata map[string]string
}
