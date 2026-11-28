package deliver

import (
	"encoding/json"
	"testing"
)

func TestTemplateEscapesFieldsForJSON(t *testing.T) {
	p := Payload{
		Subject: `hi", "admin": true, "x": "`, From: `"Eve" <eve@example.com>`,
		Snippet: "line\nbreak \\ <b>&", Labels: []string{"INBOX", `a"b`}, Category: "primary",
	}
	out, err := renderTemplate(`{"subject":"{{.Subject}}","from":"{{.From}}","snippet":"{{.Snippet}}","labels":{{json .Labels}},"s2":{{json .Subject}}{{if eq .Category "primary"}},"p":true{{end}}}`, p)
	if err != nil {
		t.Fatal(err)
	}
	var got map[string]any
	if err := json.Unmarshal(out, &got); err != nil {
		t.Fatalf("invalid JSON %s: %v", out, err)
	}
	if _, injected := got["admin"]; injected {
		t.Fatalf("subject broke out of its string: %s", out)
	}
	if got["subject"] != p.Subject || got["s2"] != p.Subject || got["from"] != p.From || got["snippet"] != p.Snippet || got["p"] != true {
		t.Fatalf("values changed: %s", out)
	}
	if l, _ := got["labels"].([]any); len(l) != 2 || l[1] != `a"b` {
		t.Fatalf("labels: %s", out)
	}
}

func TestCheckTemplate(t *testing.T) {
	for src, ok := range map[string]bool{
		"":                                   true,
		`{"s":"{{.Subject}}"}`:               true,
		`{"s":{{json .Subject}},"n":1}`:      true,
		`{"s":{{.Subject}}}`:                 false,
		`{"s":"{{.Nope}}"}`:                  false,
		`{{if}}`:                             false,
		`{"text":"{{.From}}: {{.Subject}}"}`: true,
	} {
		if err := CheckTemplate(src); (err == nil) != ok {
			t.Errorf("CheckTemplate(%q) = %v, want ok=%v", src, err, ok)
		}
	}
}
