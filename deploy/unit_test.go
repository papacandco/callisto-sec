package deploy

import (
	"bufio"
	"os"
	"strings"
	"testing"
)

// The hardening block of spec §6.3, word for word.
var required = []string{
	"User=callisto-sec",
	"AmbientCapabilities=CAP_NET_ADMIN",
	"CapabilityBoundingSet=CAP_NET_ADMIN",
	"NoNewPrivileges=yes",
	"ProtectSystem=strict",
	"ProtectHome=yes",
	"PrivateTmp=yes",
	"PrivateDevices=yes",
	"StateDirectory=callisto-sec",
	"StateDirectoryMode=0700",
	"ReadOnlyPaths=/etc/callisto-sec",
	"RestrictAddressFamilies=AF_UNIX AF_NETLINK AF_INET AF_INET6",
	"SystemCallFilter=@system-service",
	"SystemCallArchitectures=native",
	"MemoryDenyWriteExecute=yes",
	"LockPersonality=yes",
	"RestrictNamespaces=yes",
	"RestrictSUIDSGID=yes",
	"ProtectClock=yes",
	"ProtectKernelTunables=yes",
	"ProtectKernelModules=yes",
	"ProtectControlGroups=yes",
	"Restart=always",
	"RestartSec=10",
	"RestartPreventExitStatus=78",
	"ExecStart=/usr/local/bin/callisto-sec run",
}

func TestUnitHardening(t *testing.T) {
	f, err := os.Open("callisto-sec.service")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	lines := map[string]int{}
	keys := map[string]int{}
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
			continue
		}
		lines[line]++
		if k, _, ok := strings.Cut(line, "="); ok {
			keys[k]++
		}
		if strings.Contains(line, "CAP_SYS_ADMIN") || line == "User=root" || strings.HasPrefix(line, "Group=root") {
			t.Errorf("forbidden line %q", line)
		}
		for _, k := range []string{"ExecStartPre", "ExecStartPost", "ExecReload", "ExecStop", "PermissionsStartOnly", "ReadWritePaths"} {
			if strings.HasPrefix(line, k+"=") {
				t.Errorf("unexpected directive %q", line)
			}
		}
	}
	if err := sc.Err(); err != nil {
		t.Fatal(err)
	}
	for _, want := range required {
		if lines[want] != 1 {
			t.Errorf("missing or repeated: %q", want)
		}
		k, _, _ := strings.Cut(want, "=")
		if keys[k] != 1 {
			t.Errorf("%s set %d times", k, keys[k])
		}
	}
}
