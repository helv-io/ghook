package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const testClient = `{"web":{"client_id":"test.apps.googleusercontent.com","client_secret":"s"}}`
const testSA = `{"type":"service_account","project_id":"demo-proj","client_email":"sa@demo-proj.iam.gserviceaccount.com"}`

func TestLoadDoesNotReadSecretFiles(t *testing.T) {
	t.Setenv("GOOGLE_CLIENT_JSON", testClient)
	t.Setenv("PUBSUB_SA_JSON", testSA)
	t.Setenv("PUBLIC_URL", "https://ghook.example.com")
	cfg := Load()
	if cfg.GoogleClient != "" || cfg.PubSubSA != "" {
		t.Fatalf("Load read secret files before the privilege drop: client=%q sa=%q", cfg.GoogleClient, cfg.PubSubSA)
	}
	if !strings.HasSuffix(cfg.GoogleRedirect(), "/admin/google/callback") {
		t.Fatalf("redirect: %s", cfg.GoogleRedirect())
	}
}

func TestLoadFilesFromJSONEnv(t *testing.T) {
	t.Setenv("GOOGLE_CLIENT_FILE", "")
	t.Setenv("PUBSUB_SA_FILE", "")
	t.Setenv("GOOGLE_CLIENT_JSON", testClient)
	t.Setenv("PUBSUB_SA_JSON", testSA)
	t.Setenv("PUBLIC_URL", "https://ghook.example.com")
	t.Setenv("PUBSUB_PROJECT", "")
	t.Setenv("PUBSUB_PUSH_EMAIL", "")
	cfg := Load()
	if err := cfg.LoadFiles(); err != nil {
		t.Fatal(err)
	}
	if !cfg.Ready() {
		t.Fatal("expected Ready after LoadFiles")
	}
	if cfg.GoogleClient != testClient {
		t.Fatalf("GoogleClient: %q", cfg.GoogleClient)
	}
	if cfg.PubSubProject != "demo-proj" {
		t.Fatalf("PubSubProject: %q", cfg.PubSubProject)
	}
	if cfg.PushEmail != "sa@demo-proj.iam.gserviceaccount.com" {
		t.Fatalf("PushEmail: %q", cfg.PushEmail)
	}
	if !cfg.PubSubReady() {
		t.Fatal("expected PubSubReady")
	}
}

func TestLoadFilesFromFile(t *testing.T) {
	dir := t.TempDir()
	clientPath := filepath.Join(dir, "google-client.json")
	saPath := filepath.Join(dir, "pubsub-sa.json")
	if err := os.WriteFile(clientPath, []byte(testClient), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(saPath, []byte(testSA), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("GOOGLE_CLIENT_FILE", clientPath)
	t.Setenv("PUBSUB_SA_FILE", saPath)
	t.Setenv("GOOGLE_CLIENT_JSON", "")
	t.Setenv("PUBSUB_SA_JSON", "")
	t.Setenv("PUBLIC_URL", "https://ghook.example.com")
	t.Setenv("PUBSUB_PROJECT", "")
	cfg := Load()
	if cfg.Ready() {
		t.Fatal("Load must not mark the instance ready before LoadFiles")
	}
	if err := cfg.LoadFiles(); err != nil {
		t.Fatal(err)
	}
	if !cfg.Ready() {
		t.Fatal("expected Ready after reading 0600 files")
	}
	if cfg.GoogleClient != testClient {
		t.Fatalf("GoogleClient: %q", cfg.GoogleClient)
	}
	if cfg.PubSubSA != testSA {
		t.Fatalf("PubSubSA: %q", cfg.PubSubSA)
	}
}

func TestLoadFilesErrorsWhenFileMissing(t *testing.T) {
	t.Setenv("GOOGLE_CLIENT_FILE", filepath.Join(t.TempDir(), "missing.json"))
	t.Setenv("GOOGLE_CLIENT_JSON", testClient)
	t.Setenv("PUBSUB_SA_FILE", "")
	t.Setenv("PUBSUB_SA_JSON", "")
	cfg := Load()
	err := cfg.LoadFiles()
	if err == nil {
		t.Fatal("expected error when GOOGLE_CLIENT_FILE is set but unreadable")
	}
	if !strings.Contains(err.Error(), "GOOGLE_CLIENT_FILE") {
		t.Fatalf("error should name the env key: %v", err)
	}
	if cfg.GoogleClient != "" {
		t.Fatalf("GoogleClient should stay empty on error, got %q", cfg.GoogleClient)
	}
}

func TestLoadFilesEmptyWhenUnset(t *testing.T) {
	t.Setenv("GOOGLE_CLIENT_FILE", "")
	t.Setenv("GOOGLE_CLIENT_JSON", "")
	t.Setenv("PUBSUB_SA_FILE", "")
	t.Setenv("PUBSUB_SA_JSON", "")
	t.Setenv("PUBLIC_URL", "https://ghook.example.com")
	cfg := Load()
	if err := cfg.LoadFiles(); err != nil {
		t.Fatal(err)
	}
	if cfg.Ready() {
		t.Fatal("unset client must not be ready")
	}
}
