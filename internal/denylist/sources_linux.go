//go:build linux

package denylist

// DefaultSources returns the paths of a Linux host.
func DefaultSources() Sources {
	return Sources{
		ResolvConf:    []string{"/etc/resolv.conf", "/run/systemd/resolve/resolv.conf"},
		ProcRoute:     "/proc/net/route",
		ProcIPv6Route: "/proc/net/ipv6_route",
	}
}
