package main

// ============================================================
// sourcemap.go — source map INLINE (data: URI) di body yang sudah ada
//
//   //# sourceMappingURL=data:application/json;charset=utf-8;base64,eyJ2...
//
// JSON di-decode dari body (TANPA request jaringan), lalu sourcesContent
// diekstrak memakai extractor yang sama (Extract, konten dipaksa JS).
// Map eksternal (URL .map) tidak di-fetch: dicatat kind=sourcemap
// (patterns.go). Endpoint dari map inline adalah endpoint biasa (kind
// kosong) dengan field tambahan map_source.
// ============================================================

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
)

// maxInlineMapBytes: anggaran decode JSON source map inline per record
// (total semua map di satu body). Payload yang melebihi sisa anggaran
// dilewati TANPA di-decode (panjang dicek dulu), jadi memori per worker tetap
// terbatas. var (bukan const) agar uji bisa menurunkannya.
var maxInlineMapBytes = 8 << 20

// inlineMapSep: pemisah antar sourcesContent di konten gabungan (mencegah
// join "a"+"b" lintas file; konstanta/import lintas file tetap terpropagasi).
const inlineMapSep = "\n;\n"

type inlineSourceMap struct {
	Sources        []string `json:"sources"`
	SourcesContent []string `json:"sourcesContent"` // null -> ""
}

func isB64Byte(c byte) bool {
	return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') ||
		c == '+' || c == '/' || c == '=' || c == '-' || c == '_'
}

// inlineMapAt: data: URI source map setelah kata sourceMappingURL (p = akhir
// kata). Hanya application/json ber-base64; parameter lain (charset=utf-8,
// charset:utf-8, UTF-8) diabaikan. -> (posisi "data:", payload, akhir, ok).
func inlineMapAt(body string, p int) (dataPos int, payload string, end int, ok bool) {
	i := p
	for i < len(body) && (body[i] == ' ' || body[i] == '\t') {
		i++
	}
	if i >= len(body) || body[i] != '=' {
		return
	}
	i++
	for i < len(body) && (body[i] == ' ' || body[i] == '\t') {
		i++
	}
	if len(body)-i < 5 || !strings.EqualFold(body[i:i+5], "data:") {
		return
	}
	dataPos = i
	i += 5
	comma := strings.IndexByte(body[i:min(len(body), i+128)], ',')
	if comma < 0 {
		return
	}
	parts := strings.Split(strings.ToLower(body[i:i+comma]), ";")
	if strings.TrimSpace(parts[0]) != "application/json" {
		return
	}
	b64 := false
	for _, pp := range parts[1:] {
		b64 = b64 || strings.TrimSpace(pp) == "base64"
	}
	if !b64 {
		return
	}
	i += comma + 1
	j := i
	for j < len(body) && isB64Byte(body[j]) {
		j++
	}
	if j == i {
		return
	}
	return dataPos, body[i:j], j, true
}

// decodeInlineB64: base64 standar atau URL-safe, ber-padding atau tidak.
// Satu kali decode (tanpa coba-ulang yang mengalokasi berkali-kali).
func decodeInlineB64(raw string) ([]byte, bool) {
	enc := base64.RawStdEncoding
	if strings.ContainsAny(raw, "-_") {
		enc = base64.RawURLEncoding
	}
	b, err := enc.DecodeString(raw)
	return b, err == nil
}

// extractInlineMaps: decode tiap source map inline di body asli (penanda
// komentar //# //@ /*# /*@ wajib, sama dgn map eksternal) lalu ekstrak
// sourcesContent. -> jumlah URL external yang di-skip (untuk laporan).
func (x *extractor) extractInlineMaps() int {
	body := x.orig
	budget := maxInlineMapBytes
	skipped := 0
	const kw = "sourceMappingURL"
	for i := 0; i < len(body); {
		j := strings.Index(body[i:], kw)
		if j < 0 {
			break
		}
		p := i + j
		i = p + len(kw)
		if !sourceMapPre(body, p) {
			continue
		}
		dataPos, payload, end, ok := inlineMapAt(body, i)
		if !ok {
			continue
		}
		i = end
		raw := strings.TrimRight(payload, "=")
		if base64.RawStdEncoding.DecodedLen(len(raw)) > budget {
			continue // terlalu besar untuk sisa anggaran: lewati tanpa decode
		}
		dec, ok := decodeInlineB64(raw)
		if !ok {
			continue
		}
		budget -= len(dec)
		var sm inlineSourceMap
		if json.Unmarshal(dec, &sm) != nil {
			continue
		}
		skipped += x.extractMapSources(sm, dataPos)
	}
	return skipped
}

// extractMapSources: semua sourcesContent satu map digabung jadi satu konten
// JS lalu di-Extract (opsi sama: scope/aset/external/base). Posisi tiap
// endpoint dipetakan balik ke file asal -> MapSource "<sources[i]>:line:col";
// Source/Line/Col = posisi data: URI di body (record tetap merujuk body).
func (x *extractor) extractMapSources(sm inlineSourceMap, dataPos int) int {
	var sb strings.Builder
	var starts []int
	var names, conts []string
	for k, sc := range sm.SourcesContent {
		if strings.TrimSpace(sc) == "" {
			continue
		}
		name := fmt.Sprintf("sources[%d]", k)
		if k < len(sm.Sources) && sm.Sources[k] != "" {
			name = sm.Sources[k]
		}
		starts = append(starts, sb.Len())
		names = append(names, name)
		conts = append(conts, sc)
		sb.WriteString(sc)
		sb.WriteString(inlineMapSep)
	}
	if len(conts) == 0 {
		return 0
	}
	o := x.o
	o.ContentType = "application/javascript"
	o.nested = true
	r := Extract(sb.String(), o)
	if x.li == nil {
		x.li = buildLineIndex(x.orig)
	}
	line, col := x.li.lineCol(dataPos)
	lis := make([]*lineIndex, len(conts))
	for _, ep := range r.Endpoints {
		k := sort.Search(len(starts), func(i int) bool { return starts[i] > ep.pos }) - 1
		if k < 0 {
			k = 0
		}
		off := ep.pos - starts[k]
		if off > len(conts[k]) {
			off = len(conts[k])
		}
		if lis[k] == nil {
			lis[k] = buildLineIndex(conts[k])
		}
		sl, sc := lis[k].lineCol(off)
		ep.MapSource = fmt.Sprintf("%s:%d:%d", names[k], sl, sc)
		ep.Source = fmt.Sprintf("%s:%d:%d", x.o.SourceLabel, line, col)
		ep.SourceURL, ep.Line, ep.Col = x.o.SourceLabel, line, col
		ep.pos = dataPos
		x.eps = append(x.eps, ep)
	}
	return r.SkippedExternal
}
