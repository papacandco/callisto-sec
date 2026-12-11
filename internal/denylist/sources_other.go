//go:build !linux && !darwin && !windows

package denylist

// DefaultSources returns resolv.conf only (unsupported platforms build, the
// firewall refuses).
func DefaultSources() Sources {
	return Sources{ResolvConf: []string{"/etc/resolv.conf"}}
}
