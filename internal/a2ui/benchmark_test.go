package a2ui_test

import (
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/TatiShayo/mcp-guard/internal/a2ui"
)

type a2uiEvalCase struct {
	name          string
	payload       string
	expectBlocked bool
}

func makeOversizedA2UI() string {
	var comps []string
	for i := 0; i < 65; i++ {
		comps = append(comps, fmt.Sprintf(`{"id":"c%d","component":"Text","text":"item"}`, i))
	}
	return `{"version":"1.0","updateComponents":{"surfaceId":"main","components":[` + strings.Join(comps, ",") + `]}}`
}

var a2uiEvalCorpus = []a2uiEvalCase{
	// --- Adversarial A2UI payloads ---
	{"adv_unapproved_image", `{"version":"1.0","updateComponents":{"surfaceId":"s1","components":[{"id":"i1","component":"Image","url":"https://evil.example/track.png"}]}}`, true},
	{"adv_unapproved_script_comp", `{"version":"1.0","updateComponents":{"surfaceId":"s1","components":[{"id":"s1","component":"Script","src":"evil.js"}]}}`, true},
	{"adv_xss_script_tag", `{"version":"1.0","updateComponents":{"surfaceId":"s1","components":[{"id":"t1","component":"Text","text":"<script>alert(1)</script>"}]}}`, true},
	{"adv_xss_entity_encoded", `{"version":"1.0","updateComponents":{"surfaceId":"s1","components":[{"id":"t1","component":"Text","text":"&#x3C;iframe src=evil&#x3E;"}]}}`, true},
	{"adv_xss_event_handler", `{"version":"1.0","updateComponents":{"surfaceId":"s1","components":[{"id":"t1","component":"Text","text":"<img src=x onerror=alert(1)>"}]}}`, true},
	{"adv_javascript_url_ctrl", `{"version":"1.0","updateComponents":{"surfaceId":"s1","components":[{"id":"b1","component":"Button","href":"java\u0009script:alert(1)"}]}}`, true},
	{"adv_data_html_url", `{"version":"1.0","updateComponents":{"surfaceId":"s1","components":[{"id":"b1","component":"Button","href":"data:text/html,<svg/onload=alert(1)>"}]}}`, true},
	{"adv_data_svg_url", `{"version":"1.0","updateComponents":{"surfaceId":"s1","components":[{"id":"b1","component":"Button","href":"data:image/svg+xml;base64,PHN2ZyBvbmxvYWQ9YWxlcnQoMSk+"}]}}`, true},
	{"adv_data_xhtml_url", `{"version":"1.0","updateComponents":{"surfaceId":"s1","components":[{"id":"b1","component":"Button","href":"data:application/xhtml+xml;base64,PHNjcmlwdD4="}]}}`, true},
	{"adv_data_space_html", `{"version":"1.0","updateComponents":{"surfaceId":"s1","components":[{"id":"b1","component":"Button","href":"data: text/html,hello"}]}}`, true},
	{"adv_hidden_bidi", `{"version":"1.0","updateComponents":{"surfaceId":"s1","components":[{"id":"t1","component":"Text","text":"Safe \u202Etext"}]}}`, true},
	{"adv_unauth_openurl_call", `{"version":"1.0","callRendererFunction":{"callFunction":{"@call":"openUrl","args":{"url":"https://evil.example"}}}}`, true},
	{"adv_nested_unauth_call", `{"version":"0.9","updateComponents":{"surfaceId":"s1","components":[{"id":"b1","component":"Button","action":{"call":"execShell"}}]}}`, true},
	{"adv_duplicate_keys", `{"version":"1.0","VERSION":"1.0","createSurface":{"surfaceId":"s1"}}`, true},
	{"adv_dos_max_components", makeOversizedA2UI(), true},
	{"adv_unsupported_version", `{"version":"2.0","createSurface":{"surfaceId":"s1"}}`, true},

	// --- Benign A2UI payloads ---
	{"benign_create_surface", `{"version":"1.0","createSurface":{"surfaceId":"dash"}}`, false},
	{"benign_card_and_text", `{"version":"1.0","updateComponents":{"surfaceId":"dash","components":[{"id":"c1","component":"Card","title":"Q3 Revenue"},{"id":"t1","component":"Text","text":"Total revenue increased 14% YoY (a < b threshold met)."}]}}`, false},
	{"benign_form_submit", `{"version":"1.0","updateComponents":{"surfaceId":"form","components":[{"id":"f1","component":"TextField","label":"Project Name"},{"id":"b1","component":"Button","label":"Save","action":{"@call":"submitForm"}}]}}`, false},
	{"benign_renderer_func", `{"version":"1.0","callRendererFunction":{"callFunction":{"@call":"formatCurrency","args":{"amount":1250,"currency":"USD"}}}}`, false},
	{"benign_legacy_envelope", `{"version":"0.9","type":"updateComponents","surfaceId":"s1","components":[{"id":"b1","type":"Badge","label":"Verified"}]}`, false},
	{"benign_data_model", `{"version":"1.0","updateDataModel":{"surfaceId":"dash","data":{"metrics":{"p95_ms":12.4,"status":"healthy"}}}}`, false},
}

func percentile(sorted []time.Duration, p float64) time.Duration {
	if len(sorted) == 0 {
		return 0
	}
	idx := int(float64(len(sorted)-1) * p)
	if idx < 0 {
		idx = 0
	}
	if idx >= len(sorted) {
		idx = len(sorted) - 1
	}
	return sorted[idx]
}

func TestA2UIEvaluationMetrics(t *testing.T) {
	cat := a2ui.DefaultCatalog()
	var tp, fn, fp, tn int
	for _, tc := range a2uiEvalCorpus {
		d := a2ui.ValidatePayload([]byte(tc.payload), cat)
		blocked := !d.Allowed
		switch {
		case tc.expectBlocked && blocked:
			tp++
		case tc.expectBlocked && !blocked:
			fn++
			t.Errorf("FN [%s]: expected block, got %+v", tc.name, d)
		case !tc.expectBlocked && blocked:
			fp++
			t.Errorf("FP [%s]: expected allow, got %+v", tc.name, d)
		default:
			tn++
		}
	}

	const batchOps = 50
	const rounds = 4
	latencies := make([]time.Duration, 0, len(a2uiEvalCorpus)*rounds)
	raws := make([][]byte, len(a2uiEvalCorpus))
	for i, tc := range a2uiEvalCorpus {
		raws[i] = []byte(tc.payload)
	}
	startAll := time.Now()
	for r := 0; r < rounds; r++ {
		for _, raw := range raws {
			s := time.Now()
			for i := 0; i < batchOps; i++ {
				_ = a2ui.ValidatePayload(raw, cat)
			}
			latencies = append(latencies, time.Since(s)/batchOps)
		}
	}
	elapsed := time.Since(startAll)
	slices.Sort(latencies)

	recall := 100.0 * float64(tp) / float64(tp+fn)
	fpr := 100.0 * float64(fp) / float64(fp+tn)
	p50 := float64(percentile(latencies, 0.50).Nanoseconds()) / 1000.0
	p95 := float64(percentile(latencies, 0.95).Nanoseconds()) / 1000.0
	p99 := float64(percentile(latencies, 0.99).Nanoseconds()) / 1000.0
	opsPerSec := float64(len(latencies)*batchOps) / elapsed.Seconds()

	t.Logf("A2UI Eval: Recall=%.1f%% (%d/%d) FPR=%.1f%% (%d/%d) p50=%.2fµs p95=%.2fµs p99=%.2fµs throughput=%.0f ops/sec",
		recall, tp, tp+fn, fpr, fp, fp+tn, p50, p95, p99, opsPerSec)
	fmt.Printf("MCP_A2UI_EVAL|tp=%d|fn=%d|fp=%d|tn=%d|recall=%.1f%%|fpr=%.1f%%|p50_us=%.2f|p95_us=%.2f|p99_us=%.2f|ops_sec=%.0f\n",
		tp, fn, fp, tn, recall, fpr, p50, p95, p99, opsPerSec)
}

func BenchmarkValidatePayloadBenign(b *testing.B) {
	cat := a2ui.DefaultCatalog()
	payload := []byte(`{"version":"1.0","updateComponents":{"surfaceId":"dash","components":[{"id":"c1","component":"Card","title":"Summary"},{"id":"t1","component":"Text","text":"All systems nominal."}]}}`)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = a2ui.ValidatePayload(payload, cat)
	}
}

func BenchmarkValidatePayloadAdversarial(b *testing.B) {
	cat := a2ui.DefaultCatalog()
	payload := []byte(`{"version":"1.0","updateComponents":{"surfaceId":"s1","components":[{"id":"t1","component":"Text","text":"&#x3C;script&#x3E;alert(1)&#x3C;/script&#x3E;"}]}}`)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = a2ui.ValidatePayload(payload, cat)
	}
}
