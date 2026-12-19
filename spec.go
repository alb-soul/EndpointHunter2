package main

// ============================================================
// spec.go — spec OpenAPI 3 / Swagger 2: method dari kunci path item
//
//   "paths": {"/pets": {"get": {..}, "post": {..}}}    (JSON)
//   paths:\n  /pets:\n    get: ..\n    post: ..         (YAML)
//
// Satu endpoint per kunci method (eksplisit). Path item tanpa kunci method
// ($ref, hanya summary/parameters) tetap GET default seperti dulu.
// ============================================================

import "strings"

// specVerbs: kunci operasi path item (OpenAPI 3 / Swagger 2). "trace" sengaja
// tidak ikut (validHTTPMethod tidak mengenalnya).
var specVerbs = map[string]string{
	"get": "GET", "put": "PUT", "post": "POST", "delete": "DELETE",
	"options": "OPTIONS", "head": "HEAD", "patch": "PATCH",
}

// specScanMax: batas byte pemindaian satu path item (spec besar tetap linear).
const specScanMax = 256 << 10

// detectAPISpec: dokumen OpenAPI/Swagger? -> (spec, yamlDoc).
// JSON: kunci "openapi"/"swagger" (diikuti ':'); YAML: baris top-level
// `openapi:` / `swagger:`.
func detectAPISpec(c string) (spec, yamlDoc bool) {
	for _, k := range []string{"openapi:", "swagger:"} {
		if strings.HasPrefix(c, k) || strings.Contains(c, "\n"+k) {
			return true, true
		}
	}
	for _, k := range []string{`"openapi"`, `"swagger"`} {
		for i := 0; i < len(c); {
			j := strings.Index(c[i:], k)
			if j < 0 {
				break
			}
			p := i + j + len(k)
			for p < len(c) && isWSByte(c[p]) {
				p++
			}
			if p < len(c) && c[p] == ':' {
				return true, false
			}
			i += j + 1
		}
	}
	return false, false
}

// specMethodsAt: method dari path item yang nilainya dimulai setelah ':' di
// afterColon. keyStart = awal kunci path (quote pembuka bila ber-quote).
func specMethodsAt(c string, keyStart, afterColon int) []string {
	i := afterColon
	for i < len(c) && isWSByte(c[i]) {
		i++
	}
	if i < len(c) && c[i] == '{' {
		return specMethodsJSON(c, i)
	}
	return specMethodsYAML(c, keyStart)
}

// specMethodsJSON: kunci level-1 objek yang dimulai di c[open]=='{'.
// Kunci bersarang (schema properties "get") diabaikan.
func specMethodsJSON(c string, open int) []string {
	end := open + specScanMax
	if end > len(c) {
		end = len(c)
	}
	var out []string
	seen := map[string]bool{}
	depth := 0
	for j := open; j < end; j++ {
		switch c[j] {
		case '{', '[':
			depth++
		case '}', ']':
			depth--
			if depth == 0 {
				return out
			}
		case '"', '\'':
			q := c[j]
			k := j + 1
			for k < end && c[k] != q {
				if c[k] == '\\' {
					k++
				}
				k++
			}
			if k >= end {
				return out
			}
			if depth == 1 {
				p := k + 1
				for p < end && isWSByte(c[p]) {
					p++
				}
				if p < end && c[p] == ':' {
					if m, ok := specVerbs[strings.ToLower(c[j+1:k])]; ok && !seen[m] {
						seen[m] = true
						out = append(out, m)
					}
				}
			}
			j = k
		}
	}
	return out
}

// specMethodsYAML: kunci blok YAML satu tingkat di bawah kunci path
// (indentasi anak pertama), sampai baris dgn indentasi <= kunci path.
func specMethodsYAML(c string, keyStart int) []string {
	ls := strings.LastIndexByte(c[:keyStart], '\n') + 1
	for k := ls; k < keyStart; k++ {
		if c[k] != ' ' && c[k] != '\t' {
			return nil // bukan kunci blok (flow mapping / teks)
		}
	}
	indent := keyStart - ls
	nl := strings.IndexByte(c[keyStart:], '\n')
	if nl < 0 {
		return nil
	}
	i := keyStart + nl + 1
	end := i + specScanMax
	if end > len(c) {
		end = len(c)
	}
	var out []string
	seen := map[string]bool{}
	child := -1
	for i < end {
		line := c[i:end]
		if j := strings.IndexByte(line, '\n'); j >= 0 {
			line = line[:j]
		}
		i += len(line) + 1
		line = strings.TrimRight(line, " \t\r")
		ind := 0
		for ind < len(line) && (line[ind] == ' ' || line[ind] == '\t') {
			ind++
		}
		rest := line[ind:]
		if rest == "" || rest[0] == '#' {
			continue
		}
		if ind <= indent {
			break
		}
		if child < 0 {
			child = ind
		}
		if ind != child {
			continue
		}
		if k := strings.IndexByte(rest, ':'); k > 0 {
			if m, ok := specVerbs[strings.ToLower(strings.Trim(rest[:k], `"' `))]; ok && !seen[m] {
				seen[m] = true
				out = append(out, m)
			}
		}
	}
	return out
}

// extractSpecPaths: kunci path spec diproses SEBELUM pola lain —
// generic-quoted-path (JSON) / bare-path-prose (YAML) sebelumnya mengklaim
// literal yang sama tanpa method (YAML `/a/{id}:` bahkan terpotong jadi
// `/a/`). Satu emit per method eksplisit; tanpa kunci method -> GET default.
func (x *extractor) extractSpecPaths(claimed map[int]bool, yaml bool) {
	for pi := range extractionPatterns {
		pat := &extractionPatterns[pi]
		if !pat.SpecKey || (pat.YAMLOnly && !yaml) {
			continue
		}
		for _, loc := range pat.findAll(x.c, x.lowerC) {
			s, e := loc[pat.URLGroup*2], loc[pat.URLGroup*2+1]
			if s < 0 || e < 0 || claimed[s] {
				continue
			}
			keyStart := s
			if s > 0 && (x.c[s-1] == '"' || x.c[s-1] == '\'') {
				keyStart = s - 1
			}
			ok := false
			if ms := specMethodsAt(x.c, keyStart, loc[1]); len(ms) > 0 {
				for _, m := range ms {
					ok = x.emit(pat, pat.Kind, pat.Args, pat.Validate, s, e, m, true) || ok
				}
			} else {
				ok = x.emit(pat, pat.Kind, pat.Args, pat.Validate, s, e, "", false)
			}
			if ok {
				claimed[s] = true
			}
		}
	}
}
