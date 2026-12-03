package web

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"filippo.io/age"

	"github.com/helv-io/ghook/internal/payloadenc"
	"github.com/helv-io/ghook/internal/store"
)

func TestAPIPayloadKeyWarnsOnlyForLegacy(t *testing.T) {
	srv, db := testServer(t)
	_, scoped, _ := loginAs(t, srv, db, "u-1", "ada@example.com", "Ada")
	key := mintKey(t, scoped, store.ScopeWrite)

	legacy, err := age.GenerateX25519Identity()
	if err != nil {
		t.Fatal(err)
	}
	pq, err := age.GenerateHybridIdentity()
	if err != nil {
		t.Fatal(err)
	}
	create := func(name, pub string) (apiResult, targetView) {
		body, _ := json.Marshal(map[string]string{"name": name, "url": "https://example.com/" + name, "payload_pubkey": pub})
		r := callAPI(t, srv, "POST", "/api/v1/targets", key, string(body))
		var tv targetView
		_ = json.Unmarshal(r.Data, &tv)
		return r, tv
	}

	if r, tv := create("old", legacy.Recipient().String()); r.Code != http.StatusCreated || tv.PayloadKeyWarning != payloadenc.LegacyWarning {
		t.Fatalf("legacy key: %d %s", r.Code, r.Data)
	}
	if r, tv := create("new", pq.Recipient().String()); r.Code != http.StatusCreated || tv.PayloadKeyWarning != "" || !strings.HasPrefix(tv.PayloadPubKey, "age1pq1") {
		t.Fatalf("post-quantum key: %d %s", r.Code, r.Data)
	}
	if r, _ := create("none", ""); r.Code != http.StatusCreated || strings.Contains(string(r.Data), "payload_pubkey_warning") {
		t.Fatalf("no key: %d %s", r.Code, r.Data)
	}
	if r, _ := create("bad", "age1pq1nonsense"); r.Code != http.StatusBadRequest {
		t.Fatalf("bad post-quantum key: %d", r.Code)
	}
}

func TestTargetPageWarnsOnLegacyKey(t *testing.T) {
	srv, db := testServer(t)
	ck, scoped, _ := loginAs(t, srv, db, "u-1", "ada@example.com", "Ada")
	legacy, _ := age.GenerateX25519Identity()
	pq, _ := age.GenerateHybridIdentity()
	old, err := scoped.SaveTarget(store.Target{Name: "old", URL: "https://example.com/old", PayloadPubKey: legacy.Recipient().String()}, "", false)
	if err != nil {
		t.Fatal(err)
	}
	cur, err := scoped.SaveTarget(store.Target{Name: "cur", URL: "https://example.com/cur", PayloadPubKey: pq.Recipient().String()}, "", false)
	if err != nil {
		t.Fatal(err)
	}
	if body := read(t, get(srv, "/admin/targets/"+itoa(old.ID), ck)); !strings.Contains(body, payloadenc.LegacyWarning) {
		t.Fatal("legacy key page has no warning")
	}
	if body := read(t, get(srv, "/admin/targets/"+itoa(cur.ID), ck)); strings.Contains(body, payloadenc.LegacyWarning) {
		t.Fatal("post-quantum key page warns")
	}
}
