package web

import (
	"context"
	"net/netip"
	"os"
	"strings"
	"testing"

	"github.com/helv-io/ghook/internal/deliver"
)

// TestMain makes target URL checks hermetic: names resolve to a public
// address unless they contain "private".
func TestMain(m *testing.M) {
	deliver.LookupIP = func(_ context.Context, _, host string) ([]netip.Addr, error) {
		if strings.Contains(host, "private") {
			return []netip.Addr{netip.MustParseAddr("10.1.2.3")}, nil
		}
		return []netip.Addr{netip.MustParseAddr("8.8.8.8")}, nil
	}
	os.Exit(m.Run())
}
