//go:build darwin

package pf

import (
	"errors"
	"fmt"
	"net/netip"
	"runtime"
	"syscall"
	"time"
	"unsafe"

	"github.com/papacandco/callisto-sec/internal/nft"
)

// Device is the pf control device.
const Device = "/dev/pf"

// PF is the agent's pf backend. Every call opens /dev/pf (root only).
type PF struct{ device string }

var _ nft.Firewall = (*PF)(nil)

// New checks that /dev/pf can be opened.
func New() (*PF, error) {
	p := &PF{device: Device}
	fd, err := p.open()
	if err != nil {
		return nil, err
	}
	_ = syscall.Close(fd)
	return p, nil
}

func (p *PF) open() (int, error) {
	fd, err := syscall.Open(p.device, syscall.O_RDWR|syscall.O_CLOEXEC, 0)
	if err != nil {
		return -1, fmt.Errorf("open %s: %w", p.device, err)
	}
	return fd, nil
}

// ioctl runs one request on a fresh descriptor. syscall.Syscall on Darwin
// is the kernel trap with the arguments in registers, which is what ioctl
// expects.
func (p *PF) ioctl(req uint32, arg unsafe.Pointer) error {
	fd, err := p.open()
	if err != nil {
		return err
	}
	defer syscall.Close(fd)
	if _, _, errno := syscall.Syscall(syscall.SYS_IOCTL, uintptr(fd), uintptr(req), uintptr(arg)); errno != 0 {
		return errno
	}
	return nil
}

// tableIoctl runs a table request whose buffer holds n elements of esize.
func (p *PF) tableIoctl(req uint32, io *pfiocTable, buf unsafe.Pointer, esize, n int) error {
	io.Buffer = uint64(uintptr(buf))
	io.Esize, io.Size = int32(esize), int32(n)
	err := p.ioctl(req, unsafe.Pointer(io))
	runtime.KeepAlive(buf)
	return err
}

// KernelExpiry is false: a pf table entry has no timeout.
func (*PF) KernelExpiry() bool { return false }

// start enables pf; already running is fine. A stopped pf drops nothing,
// so every Ensure and Block makes sure it runs.
func (p *PF) start() error {
	if err := p.ioctl(diocStart, nil); err != nil && !errors.Is(err, syscall.EEXIST) {
		return fmt.Errorf("pf start: %w", err)
	}
	return nil
}

// Ensure enables pf and creates (or reactivates) both tables, persistent.
func (p *PF) Ensure() error {
	if err := p.start(); err != nil {
		return err
	}
	tables := []pfrTable{table(Table4), table(Table6)}
	for i := range tables {
		tables[i].Flags = tflagPersist
	}
	var io pfiocTable
	if err := p.tableIoctl(diocRAddTables, &io, unsafe.Pointer(&tables[0]), sizeofTable, len(tables)); err != nil {
		return fmt.Errorf("pf add tables: %w", err)
	}
	return nil
}

// Exists reports whether both tables are active in the anchor.
func (p *PF) Exists() (bool, error) {
	n := 8
	for range 4 {
		buf := make([]pfrTable, n)
		io := pfiocTable{Table: table("")}
		if err := p.tableIoctl(diocRGetTables, &io, unsafe.Pointer(&buf[0]), sizeofTable, n); err != nil {
			if errors.Is(err, syscall.ESRCH) || errors.Is(err, syscall.ENOENT) {
				return false, nil
			}
			return false, fmt.Errorf("pf get tables: %w", err)
		}
		if int(io.Size) <= n {
			return complete(buf[:io.Size]), nil
		}
		n = int(io.Size)
	}
	return false, errors.New("pf get tables: table count keeps changing")
}

// Block adds ip to its table. ttl is kept by the agent, not by pf.
func (p *PF) Block(ip netip.Addr, _ time.Duration) error {
	if !ip.IsValid() {
		return errors.New("pf block: invalid address")
	}
	if err := p.start(); err != nil {
		return err
	}
	name, addr := tableFor(ip)
	io := pfiocTable{Table: table(name)}
	if err := p.tableIoctl(diocRAddAddrs, &io, unsafe.Pointer(&addr), sizeofAddr, 1); err != nil {
		return fmt.Errorf("pf add address: %w", err)
	}
	return nil
}

// Unblock removes ip from its table; absent (or no table) → (false, nil).
func (p *PF) Unblock(ip netip.Addr) (bool, error) {
	if !ip.IsValid() {
		return false, errors.New("pf unblock: invalid address")
	}
	name, addr := tableFor(ip)
	io := pfiocTable{Table: table(name)}
	if err := p.tableIoctl(diocRDelAddrs, &io, unsafe.Pointer(&addr), sizeofAddr, 1); err != nil {
		if errors.Is(err, syscall.ESRCH) {
			return false, nil
		}
		return false, fmt.Errorf("pf delete address: %w", err)
	}
	return io.Ndel > 0, nil
}

// Delete empties and deactivates both tables; the anchor's rules then match
// nothing. Absent → nil.
func (p *PF) Delete() error {
	for _, name := range []string{Table4, Table6} {
		io := pfiocTable{Table: table(name)}
		if err := p.ioctl(diocRClrAddrs, unsafe.Pointer(&io)); err != nil && !errors.Is(err, syscall.ESRCH) {
			return fmt.Errorf("pf clear %s: %w", name, err)
		}
	}
	tables := []pfrTable{table(Table4), table(Table6)}
	var io pfiocTable
	if err := p.tableIoctl(diocRDelTables, &io, unsafe.Pointer(&tables[0]), sizeofTable, len(tables)); err != nil && !errors.Is(err, syscall.ESRCH) {
		return fmt.Errorf("pf delete tables: %w", err)
	}
	return nil
}

// Management: macOS has no Callisto firewall table to read.
func (*PF) Management() ([]netip.Prefix, bool, error) { return nil, false, nil }
