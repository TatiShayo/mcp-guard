package a2ui_test

import (
	"testing"

	"github.com/TatiShayo/mcp-guard/internal/a2ui"
)

func FuzzValidatePayload(f *testing.F) {
	seeds := [][]byte{
		[]byte(`{"version":"1.0","createSurface":{"surfaceId":"s1"}}`),
		[]byte(`{"version":"1.0","updateComponents":{"surfaceId":"s1","components":[{"id":"t1","component":"Text","text":"hello"}]}}`),
		[]byte(`{"version":"1.0","updateComponents":{"surfaceId":"s1","components":[{"id":"t1","component":"Text","text":"<script>alert(1)</script>"}]}}`),
		[]byte(`{"version":"0.9","type":"updateComponents","surfaceId":"s1","components":[{"id":"b1","type":"Button","action":{"call":"openUrl"}}]}`),
		[]byte(`{"version":"1.0","VERSION":"1.0"}`),
		[]byte(`not json`),
	}
	for _, s := range seeds {
		f.Add(s)
	}
	cat := a2ui.DefaultCatalog()
	f.Fuzz(func(t *testing.T, data []byte) {
		d := a2ui.ValidatePayload(data, cat)
		if d.RuleID == "" {
			t.Fatalf("empty RuleID for input %q", data)
		}
		if d.Allowed && d.RuleID != "A2UI-OK" {
			t.Fatalf("allowed decision must use A2UI-OK, got %+v", d)
		}
		if !d.Allowed && d.RuleID == "A2UI-OK" {
			t.Fatalf("blocked decision must not use A2UI-OK, got %+v", d)
		}
	})
}
