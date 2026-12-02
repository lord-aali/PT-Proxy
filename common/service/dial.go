package service

import (
	"fmt"
	"net"
	"strings"
)

// Placeholder reports addresses that must not be dialed.
// Direct clients send "" or 127.0.0.1:0 to mean "use the server target".
func Placeholder(addr string) bool {
	addr = strings.TrimSpace(addr)
	if addr == "" {
		return true
	}
	_, port, err := net.SplitHostPort(addr)
	if err != nil {
		return true
	}
	return port == "" || port == "0"
}

// DialAddr picks the TCP/UDP address for a forward open.
// An explicit usable target wins. A real requested address is next.
// A placeholder (empty or port 0) uses the only registered local service.
func DialAddr(configured, requested string) (string, error) {
	if a := strings.TrimSpace(configured); !Placeholder(a) {
		return a, nil
	}
	if a := strings.TrimSpace(requested); !Placeholder(a) {
		return a, nil
	}
	mu.RLock()
	defer mu.RUnlock()
	if len(byTag) == 1 {
		for _, e := range byTag {
			if e != nil && !Placeholder(e.Addr) {
				return e.Addr, nil
			}
		}
	}
	return "", fmt.Errorf("no forward target for %q", strings.TrimSpace(requested))
}
