package deliver

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"text/template"
)

// jsonText is a payload string inside a template. Printed directly it is
// escaped for the inside of a JSON string, so "{{.Subject}}" stays one value
// whatever the sender wrote. The json function prints it as a full JSON value.
type jsonText string

func (t jsonText) String() string {
	b, _ := json.Marshal(string(t))
	s := string(b[1 : len(b)-1])
	// json.Marshal escapes <, > and & for HTML; a webhook body does not need that.
	return strings.NewReplacer(`\u003c`, "<", `\u003e`, ">", `\u0026`, "&").Replace(s)
}

// templateView is Payload as templates see it.
type templateView struct {
	Source, Route, Account, MessageID, ThreadID   jsonText
	From, To, Cc, Subject, Date, Category         jsonText
	Snippet, GmailURL, DeliveryID, Body, BodyText jsonText
	Labels                                        []jsonText
}

func viewOf(p Payload) templateView {
	v := templateView{
		Source: jsonText(p.Source), Route: jsonText(p.Route), Account: jsonText(p.Account),
		MessageID: jsonText(p.MessageID), ThreadID: jsonText(p.ThreadID), From: jsonText(p.From),
		To: jsonText(p.To), Cc: jsonText(p.Cc), Subject: jsonText(p.Subject), Date: jsonText(p.Date),
		Category: jsonText(p.Category), Snippet: jsonText(p.Snippet), GmailURL: jsonText(p.GmailURL),
		DeliveryID: jsonText(p.DeliveryID), Body: jsonText(p.Body), BodyText: jsonText(p.BodyText),
		Labels: []jsonText{},
	}
	for _, l := range p.Labels {
		v.Labels = append(v.Labels, jsonText(l))
	}
	return v
}

// raw undoes jsonText so json and the string helpers see the original value.
func raw(v any) any {
	switch x := v.(type) {
	case jsonText:
		return string(x)
	case []jsonText:
		out := make([]string, len(x))
		for i, s := range x {
			out[i] = string(s)
		}
		return out
	}
	return v
}

var templateFuncs = template.FuncMap{
	// json prints any value as JSON: {"subject": {{json .Subject}}, "labels": {{json .Labels}}}.
	"json": func(v any) (string, error) {
		var buf bytes.Buffer
		enc := json.NewEncoder(&buf)
		enc.SetEscapeHTML(false)
		if err := enc.Encode(raw(v)); err != nil {
			return "", err
		}
		return strings.TrimSuffix(buf.String(), "\n"), nil
	},
}

func parseTemplate(src string) (*template.Template, error) {
	return template.New("payload").Funcs(templateFuncs).Option("missingkey=error").Parse(src)
}

// renderTemplate fills a payload template. Every field is JSON-escaped.
func renderTemplate(src string, p Payload) ([]byte, error) {
	tpl, err := parseTemplate(src)
	if err != nil {
		return nil, fmt.Errorf("payload template: %w", err)
	}
	var buf bytes.Buffer
	if err := tpl.Execute(&buf, viewOf(p)); err != nil {
		return nil, fmt.Errorf("payload template: %w", err)
	}
	return buf.Bytes(), nil
}

// CheckTemplate reports whether a payload template parses and, filled with a
// sample message that tries to break out of its strings, yields valid JSON.
func CheckTemplate(src string) error {
	if strings.TrimSpace(src) == "" {
		return nil
	}
	sample := Payload{
		Source: "ghook", Route: "r", Account: "a@example.com", MessageID: "m", ThreadID: "t",
		From: `"Q" <q@example.com>`, To: "you@example.com", Subject: `quote " backslash \ newline` + "\n" + `end`,
		Date: "2026-01-01T00:00:00Z", Labels: []string{"INBOX", `a"b`}, Category: "primary",
		Snippet: `{"x":1}`, GmailURL: "https://mail.google.com/mail/", DeliveryID: "d", Body: "b\tc", BodyText: "b",
	}
	out, err := renderTemplate(src, sample)
	if err != nil {
		return err
	}
	if !json.Valid(out) {
		return errors.New("payload template must produce valid JSON")
	}
	return nil
}
