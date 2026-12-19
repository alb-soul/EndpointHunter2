package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const smPage = "https://app.example.com/static/js/main.abc.js"

func smExtract(body string, assets bool) []Endpoint {
	return Extract(body, ExtractOptions{SourceLabel: smPage, PageURL: smPage,
		ContentType: "application/javascript", IncludeAssets: assets, IncludeExternal: true}).Endpoints
}

// recField: nilai field record --json / <p>.jsonl (string) untuk satu endpoint.
func recField(ep Endpoint, k string) string {
	b, _ := json.Marshal(toResult(ep, ep.AbsURL, nil))
	var m map[string]interface{}
	_ = json.Unmarshal(b, &m)
	s, _ := m[k].(string)
	return s
}

func epURLs(eps []Endpoint) []string {
	var out []string
	for _, e := range eps {
		out = append(out, e.AbsURL)
	}
	return out
}

// ── Butir 14: sourceMappingURL eksternal tercatat tanpa --include-assets ──

func TestSourceMapExternalRecordedWithoutAssets(t *testing.T) {
	cases := []struct{ body, want string }{
		// relatif -> di-resolve terhadap URL file JS (bukan origin aplikasi)
		{"fetch(\"/api/a\");\n//# sourceMappingURL=main.abc.js.map\n", "https://app.example.com/static/js/main.abc.js.map"},
		{"body{}\n/*# sourceMappingURL=../css/site.css.map */\n", "https://app.example.com/static/css/site.css.map"},
		// varian lama //@ + URL absolut di host CDN (host aset) tetap tercatat
		{"x();\n//@ sourceMappingURL=https://cdn.example.com/maps/vendor.js.map\n", "https://cdn.example.com/maps/vendor.js.map"},
	}
	for _, c := range cases {
		eps := smExtract(c.body, false)
		e, ok := epsByURL(eps)[c.want]
		if !ok {
			t.Errorf("sourcemap %s tidak tercatat tanpa --include-assets (got %v)", c.want, epURLs(eps))
			continue
		}
		if k := recField(e, "kind"); k != "sourcemap" {
			t.Errorf("%s kind=%q want sourcemap", c.want, k)
		}
		if e.Method != "GET" || e.MethodExplicit {
			t.Errorf("%s method=%s explicit=%v want GET default", c.want, e.Method, e.MethodExplicit)
		}
	}
	// endpoint biasa tidak bertanda kind (field omitempty)
	e := epsByURL(smExtract("fetch(\"/api/a\");\n//# sourceMappingURL=main.abc.js.map\n", false))["https://app.example.com/api/a"]
	if k := recField(e, "kind"); k != "" {
		t.Errorf("endpoint biasa kind=%q want kosong", k)
	}
}

// Kata "sourceMappingURL" di luar komentar penanda (kode library source-map,
// regex, properti) atau data: URI tidak menghasilkan record.
func TestSourceMapExternalNegative(t *testing.T) {
	js := `var re=/\/\/[#@] ?sourceMappingURL=([^\s'"]+)/;` + "\n" +
		"o.sourceMappingURL = mapUrl;\n" +
		`var s = "sourceMappingURL=" + u;` + "\n" +
		`var t = "x sourceMappingURL=bogus.js.map";` + "\n" +
		"//# sourceMappingURL=data:application/json;base64,e30\n" +
		`fetch("/static/js/chunk.js.map");` + "\n"
	for _, e := range smExtract(js, false) {
		t.Errorf("unexpected record: %s kind=%q", e.AbsURL, recField(e, "kind"))
	}
}

// Output: .jsonl/--json selalu memuat record kind=sourcemap; .txt/-o/
// --urls-only/.curl.sh (daftar yang di-fetch pipeline) hanya dgn --include-assets.
func TestSourceMapOutputStreams(t *testing.T) {
	js := "fetch(\"/api/a\");\n//# sourceMappingURL=main.abc.js.map\n"
	mapURL := "https://app.example.com/static/js/main.abc.js.map"
	read := func(p string) string {
		b, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	for _, assets := range []bool{false, true} {
		cfg := &Config{IncludeAssets: assets, BodyFormat: "json", Silent: true, NoColor: true}
		var kept []Endpoint
		for _, e := range smExtract(js, assets) {
			if keepEndpoint(cfg, e, newKnownSet(), smPage) {
				kept = append(kept, e)
			}
		}
		cfg.OutPrefix = filepath.Join(t.TempDir(), "new-endpoints")
		if err := writeMultiStream(cfg, kept); err != nil {
			t.Fatal(err)
		}
		txt, jsonl, curl := read(cfg.OutPrefix+".txt"), read(cfg.OutPrefix+".jsonl"), read(cfg.OutPrefix+".curl.sh")
		if !strings.Contains(jsonl, `"url":"`+mapURL+`"`) || !strings.Contains(jsonl, `"kind":"sourcemap"`) {
			t.Errorf("assets=%v: jsonl tanpa record sourcemap: %s", assets, jsonl)
		}
		if got := strings.Contains(txt, mapURL); got != assets {
			t.Errorf("assets=%v: .txt memuat sourcemap=%v want %v", assets, got, assets)
		}
		if got := strings.Contains(curl, mapURL); got != assets {
			t.Errorf("assets=%v: .curl.sh memuat sourcemap=%v want %v", assets, got, assets)
		}
		if !strings.Contains(txt, "https://app.example.com/api/a") {
			t.Errorf("assets=%v: endpoint biasa hilang dari .txt: %s", assets, txt)
		}
		for _, e := range kept {
			if e.AbsURL == mapURL && !strings.Contains(printEndpoint(cfg, e), "[sourcemap]") {
				t.Errorf("tabel tanpa penanda [sourcemap]: %s", printEndpoint(cfg, e))
			}
		}
	}
	// -k known tetap berlaku untuk sourcemap
	ks := newKnownSet()
	ks.Add(mapURL)
	for _, e := range smExtract(js, false) {
		if e.AbsURL == mapURL && keepEndpoint(&Config{}, e, ks, smPage) {
			t.Errorf("sourcemap yang sudah known tidak dibuang -k")
		}
	}
}
