package deliver

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/helv-io/ghook/internal/store"
)

func TestBlockedIP(t *testing.T) {
	for ip, want := range map[string]bool{
		"127.0.0.1": true, "10.0.0.5": true, "172.20.1.1": true, "192.168.1.10": true,
		"169.254.169.254": true, "100.64.0.1": true, "0.0.0.0": true, "::1": true, "fe80::1": true,
		"fd00::1": true, "::ffff:127.0.0.1": true, "64:ff9b::a00:1": true, "2002:7f00:1::": true,
		"224.0.0.1": true, "8.8.8.8": false, "1.1.1.1": false, "2606:4700:4700::1111": false,
	} {
		if got := BlockedIP(netip.MustParseAddr(ip)); got != want {
			t.Errorf("BlockedIP(%s) = %v, want %v", ip, got, want)
		}
	}
}

func TestParseAllow(t *testing.T) {
	a, bad := ParseAllow("grok.lan, 10.42.0.0/16 192.168.1.5;FD00::/8 http://x")
	if len(bad) != 1 || bad[0] != "http://x" {
		t.Fatalf("bad entries %v", bad)
	}
	for host, want := range map[string]bool{
		"grok.lan": true, "GROK.LAN.": true, "other.lan": false, "10.42.9.9": true, "10.43.0.1": false,
		"192.168.1.5": true, "192.168.1.6": false, "fd12::1": true, "[fd12::1]": true,
	} {
		if got := a.Host(host); got != want {
			t.Errorf("Host(%s) = %v, want %v", host, got, want)
		}
	}
	if empty, _ := ParseAllow(""); !empty.Empty() {
		t.Fatal("empty list allows something")
	}
}

func stubLookup(t *testing.T, ips map[string]string) {
	t.Helper()
	prev := LookupIP
	LookupIP = func(_ context.Context, _, host string) ([]netip.Addr, error) {
		if ip, ok := ips[host]; ok {
			return []netip.Addr{netip.MustParseAddr(ip)}, nil
		}
		return []netip.Addr{netip.MustParseAddr("8.8.8.8")}, nil
	}
	t.Cleanup(func() { LookupIP = prev })
}

func TestCheckURL(t *testing.T) {
	stubLookup(t, map[string]string{"rebind.example.com": "169.254.169.254", "home.example.com": "10.42.1.2"})
	none := Allow{}
	allow, _ := ParseAllow("grok.lan,10.42.0.0/16")
	cases := []struct {
		url   string
		allow Allow
		ok    bool
	}{
		{"https://hooks.example.com/x", none, true},
		{"http://hooks.example.com/x", none, false},
		{"ftp://hooks.example.com/x", none, false},
		{"https://user:pw@hooks.example.com/x", none, false},
		{"https://127.0.0.1/x", none, false},
		{"https://[::1]/x", none, false},
		{"https://169.254.169.254/latest/meta-data", none, false},
		{"https://localhost:8080/x", none, false},
		{"https://grok.lan/x", none, false},
		{"https://intranet/x", none, false},
		{"https://rebind.example.com/x", none, false},
		{"https://home.example.com/x", none, false},
		{"https://home.example.com/x", allow, true},
		{"http://grok.lan:3000/x", allow, true},
		{"http://10.42.0.7/x", allow, true},
		{"https://10.43.0.7/x", allow, false},
		{"http://hooks.example.com/x", allow, false},
		{"https://8.8.8.8/x", none, true},
	}
	for _, c := range cases {
		err := CheckURL(context.Background(), c.url, c.allow)
		if (err == nil) != c.ok {
			t.Errorf("CheckURL(%s) err=%v, want ok=%v", c.url, err, c.ok)
		}
	}
}

// The dial guard sees the address actually connected to, so a name that
// passed the save check and later points inside is still refused.
func TestClientBlocksPrivateAtDialTime(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(204) }))
	defer srv.Close()
	u, _ := url.Parse(srv.URL)
	port := u.Port()

	_, err := NewClient(Allow{}).Get(srv.URL)
	if !errors.Is(err, ErrBlockedAddress) {
		t.Fatalf("loopback IP: %v", err)
	}
	_, err = NewClient(Allow{}).Get("http://localhost:" + port)
	if !errors.Is(err, ErrBlockedAddress) {
		t.Fatalf("name resolving to loopback: %v", err)
	}
	cidr, _ := ParseAllow("127.0.0.0/8, ::1")
	res, err := NewClient(cidr).Get(srv.URL)
	if err != nil || res.StatusCode != 204 {
		t.Fatalf("allowlisted range: %v", err)
	}
	res.Body.Close()
	host, _ := ParseAllow("localhost")
	res, err = NewClient(host).Get("http://localhost:" + port)
	if err != nil || res.StatusCode != 204 {
		t.Fatalf("allowlisted host: %v", err)
	}
	res.Body.Close()
}

func TestWorkerRefusesPlainHTTPAndPrivateTargets(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(204) }))
	defer srv.Close()
	db := openDB(t)
	tg, err := db.SaveTarget(store.Target{Name: "inside", URL: srv.URL, AuthMode: "bearer"}, "", false)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Unix(1_800_000_000, 0)
	w := &Worker{DB: db, Now: func() time.Time { return now }}
	d, err := w.SendTest(context.Background(), db, tg.ID)
	if err != nil {
		t.Fatal(err)
	}
	if d.Status != "dead" || !strings.Contains(d.LastError, "https") {
		t.Fatalf("plain http to loopback: status %s error %q", d.Status, d.LastError)
	}
	allow, _ := ParseAllow("127.0.0.1")
	w2 := &Worker{DB: db, Now: func() time.Time { return now.Add(time.Second) }, Allow: allow}
	d, err = w2.SendTest(context.Background(), db, tg.ID)
	if err != nil {
		t.Fatal(err)
	}
	if d.Status != "sent" {
		t.Fatalf("allowlisted: status %s error %q", d.Status, d.LastError)
	}
}
