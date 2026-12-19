package main

import (
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"
)

// ── Butir 13: source map inline (//# sourceMappingURL=data:...;base64,...) ──
// Endpoint diekstrak dari sourcesContent memakai extractor yang sama, dari
// body yang SUDAH ada (tanpa request jaringan).

func inlineMapComment(header string, sm map[string]interface{}) string {
	b, _ := json.Marshal(sm)
	return "//# sourceMappingURL=data:" + header + "," + base64.StdEncoding.EncodeToString(b) + "\n"
}

var inlineSM = map[string]interface{}{
	"version": 3,
	"sources": []string{"webpack:///src/api/user.ts", "webpack:///src/config.ts", "webpack:///src/empty.ts"},
	"sourcesContent": []interface{}{
		"export const getUser = (id: string) =>\n" +
			"  fetch(`/api/v2/users/${id}/profile`);\n" +
			"export const del = () => axios.delete(\"/api/v2/admin/purge\");\n",
		"export const API = \"https://api.example.com\";\n" +
			"export const ff = fetch(API + \"/v1/feature-flags\", {method: \"POST\"});\n",
		nil,
	},
	"mappings": "AAAA",
}

func TestInlineSourceMapExtract(t *testing.T) {
	for _, header := range []string{
		"application/json;base64",
		"application/json;charset=utf-8;base64",
		"application/json;charset:utf-8;base64", // varian lama webpack
		"application/json;charset=UTF-8;base64",
	} {
		body := "var a=function(){return 1};\n" + inlineMapComment(header, inlineSM)
		m := epsByURL(smExtract(body, false))
		u := "https://app.example.com/api/v2/users/{id}/profile"
		e, ok := m[u]
		if !ok {
			t.Errorf("[%s] endpoint dari sourcesContent hilang: %s (got %v)", header, u, epURLs(smExtract(body, false)))
			continue
		}
		mustHave(t, m, "https://app.example.com/api/v2/admin/purge", "DELETE")
		mustHave(t, m, "https://api.example.com/v1/feature-flags", "POST")
		// source = posisi data: URI di body asli; map_source = file asal + line:col
		if e.SourceURL != smPage || e.Line != 2 || e.Col != 22 || e.Source != smPage+":2:22" {
			t.Errorf("[%s] source=%s (%s %d:%d) want %s:2:22", header, e.Source, e.SourceURL, e.Line, e.Col, smPage)
		}
		if ms := recField(e, "map_source"); ms != "webpack:///src/api/user.ts:2:10" {
			t.Errorf("[%s] map_source=%q want webpack:///src/api/user.ts:2:10", header, ms)
		}
		if ms := recField(m["https://api.example.com/v1/feature-flags"], "map_source"); ms != "webpack:///src/config.ts:2:25" {
			t.Errorf("[%s] map_source=%q want webpack:///src/config.ts:2:25", header, ms)
		}
		mustNot(t, m, "data:")
		mustNot(t, m, ".map")
	}
}

// Endpoint yang juga ada di bundle: satu record, source tetap bundle
// (tanpa map_source); params dari sourcesContent ikut digabung.
func TestInlineSourceMapMergeWithBundle(t *testing.T) {
	body := "fetch(\"/api/v2/admin/purge\",{method:\"DELETE\"});\n" + inlineMapComment("application/json;base64", inlineSM)
	eps := smExtract(body, false)
	if got := methodsFor(eps, "https://app.example.com/api/v2/admin/purge"); len(got) != 1 || got[0] != "DELETE" {
		t.Fatalf("purge methods=%v want [DELETE]", got)
	}
	e := epsByURL(eps)["https://app.example.com/api/v2/admin/purge"]
	if e.Line != 1 || recField(e, "map_source") != "" {
		t.Errorf("duplikat harus memakai source bundle: %s map_source=%q", e.Source, recField(e, "map_source"))
	}
}

// Perilaku lama tetap: data: bukan endpoint; map kosong/rusak/bukan JSON tidak
// menghasilkan apa pun dan tidak panic.
func TestInlineSourceMapOldBehaviorAndJunk(t *testing.T) {
	bodies := []string{
		`fetch("data:application/json;base64,e30");` + "\n//# sourceMappingURL=data:application/json;base64,e30\n",
		"//# sourceMappingURL=data:application/json;base64,!!!bukan-base64\n",
		"//# sourceMappingURL=data:application/json;base64,\n",
		"//# sourceMappingURL=data:application/json;base64," + base64.StdEncoding.EncodeToString([]byte(`{"sourcesContent":`)) + "\n",
		"//# sourceMappingURL=data:application/json;base64," + base64.StdEncoding.EncodeToString([]byte(`{"sourcesContent":[1,{"a":"/api/x"}]}`)) + "\n",
		// bukan komentar penanda -> tidak di-decode
		`var s="sourceMappingURL=data:application/json;base64,` +
			base64.StdEncoding.EncodeToString([]byte(`{"sourcesContent":["fetch('/api/no-comment')"]}`)) + `";` + "\n",
	}
	for i, b := range bodies {
		if eps := smExtract(b, false); len(eps) != 0 {
			t.Errorf("body #%d: unexpected %v", i, epURLs(eps))
		}
	}
	if !strings.Contains(bodies[0], "e30") {
		t.Fatal("fixture")
	}
}

// Batas memori: anggaran decode per record (total semua map); payload yang
// melebihi sisa anggaran dilewati tanpa decode.
func TestInlineSourceMapBudget(t *testing.T) {
	mk := func(path string) string {
		return inlineMapComment("application/json;base64", map[string]interface{}{
			"sources": []string{"a.ts"}, "sourcesContent": []string{`fetch("` + path + `");`}})
	}
	one, _ := json.Marshal(map[string]interface{}{"sources": []string{"a.ts"}, "sourcesContent": []string{`fetch("/api/budget/first");`}})
	body := "x();\n" + mk("/api/budget/first") + mk("/api/budget/second")
	old := maxInlineMapBytes
	defer func() { maxInlineMapBytes = old }()

	maxInlineMapBytes = len(one) + 10 // cukup utk map pertama saja
	m := epsByURL(smExtract(body, false))
	mustHave(t, m, "https://app.example.com/api/budget/first", "GET")
	mustNot(t, m, "/api/budget/second")

	maxInlineMapBytes = len(one) - 1 // map pertama pun melebihi anggaran
	if eps := smExtract(body, false); len(eps) != 0 {
		t.Errorf("melebihi anggaran tetap di-decode: %v", epURLs(eps))
	}
	maxInlineMapBytes = old
	m = epsByURL(smExtract(body, false))
	mustHave(t, m, "https://app.example.com/api/budget/first", "GET")
	mustHave(t, m, "https://app.example.com/api/budget/second", "GET")
}

// Tanpa rekursi: map inline / sourceMappingURL di dalam sourcesContent
// (mis. node_modules) tidak di-decode/dicatat.
func TestInlineSourceMapNoRecursion(t *testing.T) {
	inner := inlineMapComment("application/json;base64", map[string]interface{}{
		"sources": []string{"deep.ts"}, "sourcesContent": []string{`fetch("/api/nested/deep");`}})
	outer := inlineMapComment("application/json;base64", map[string]interface{}{
		"sources":        []string{"webpack:///node_modules/lib/index.js"},
		"sourcesContent": []string{"fetch(\"/api/lib/top\");\n" + inner + "//# sourceMappingURL=index.js.map\n"}})
	eps := smExtract("x();\n"+outer, false)
	m := epsByURL(eps)
	e := mustHave(t, m, "https://app.example.com/api/lib/top", "GET")
	if !strings.Contains(printEndpoint(&Config{NoColor: true}, e), "[map webpack:///node_modules/lib/index.js:1:8]") {
		t.Errorf("tabel tanpa map_source: %s", printEndpoint(&Config{NoColor: true}, e))
	}
	mustNot(t, m, "/api/nested/deep")
	for _, e := range eps {
		if e.Kind != "" {
			t.Errorf("sourceMappingURL di sourcesContent ikut dicatat: %s kind=%s", e.AbsURL, e.Kind)
		}
	}
}
