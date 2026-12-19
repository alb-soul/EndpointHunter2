# endpoint-hunter2

<img src="https://img.shields.io/badge/go-1.21-blue" alt="go 1.21"/>

**JS Endpoint Discovery Tool for Bug Bounty** — extracts hidden API endpoints from JavaScript files that are usually missed by standard recon tools. Designed as the natural follow-up to [Secrethunter2](https://github.com/alb-soul/Secrethunter2) in a recon pipeline, and also usable standalone.

## Key Features

- **Endpoint extraction from JS** — detects `fetch`, `axios.*`, `$.ajax`, `$.get/post`, `XMLHttpRequest.open`, superagent, router/app definitions, URL-variable assignments, API-path literals, and absolute URLs.
- **Body-reuse mode (`--httpx-json`)** — reads `{url, body}` directly from `httpx -json -irr`, extracting endpoints from already-fetched bodies **without re-fetching**. Streaming, so it can handle huge JSONL files.
- **Fetch mode** — feed it a URL list (`-l`, args, or stdin) and it fetches each page/JS with full retry/redirect handling.
- **FlareSolverr integration** — Cloudflare-protected targets are solved automatically. Cookie sessions are cached per-domain and **re-solved on 403/429** (expired cookies).
- **Auto base-URL detection** — picks up `axios.defaults.baseURL`, `baseUrl`, `VUE_APP_*`, `process.env.* || "..."` etc., so relative paths resolve accurately.
- **Interest scoring** — each endpoint is ranked `HIGH` / `MED` / `LOW` by path keywords.
- **Scope & noise control** — default luas (semua URL absolut terlist, termasuk sibling subdomain); `--scope` / `--scope-exact` / `-bs` untuk menyempit, static-asset filtering, dan known-endpoints filter (`-k`).
- **Method attribution via variable resolution** — `fetch(VAR,{method:"POST"})` / `axios.post(VAR)` / `$.ajax` / `xhr.open` dihubungkan ke deklarasi `VAR="https://..."` sehingga label method tepat (bukan default GET).
- **Param extraction** — query params, path params (`{id}`, `/:id`), template vars, and body params (kinda guessable from `body:`/`data:`/`params:` objects) are captured.
- **Multi-format output** — colored table, plain URLs, JSON, ready-to-run `curl` commands with FUZZ-injected params and body, plus a one-command **multi-stream** `--out-prefix` (`<p>.txt` / `<p>.jsonl` / `<p>.curl.sh`).
- **Fuzz mode** — `{param}` placeholders are rewritten to `FUZZ` for direct use with ffuf/nuclei.
- **Performance** — whole-content scan (not per-line), hoisted regexes, char-window context extraction, shared keep-alive HTTP transport, concurrent workers.

## Install / Build

Requirements: Go 1.21+ (the version in `go.mod`). Pure Go standard library — no Chromium or headless browser is needed; Cloudflare-protected targets go through FlareSolverr (`--flaresolverr`).

```bash
git clone https://github.com/alb-soul/EndpointHunter2.git
cd EndpointHunter2
./install.sh
```

`install.sh` builds the binary from the repo (`go build -trimpath`, static, `CGO_ENABLED=0`) and installs a **copy** (not a symlink) to `/usr/local/bin/endpoint-hunter2`, using `sudo` only when that directory isn't writable. It never installs Go, downloads anything, or edits `PATH`/shell rc files.

- Other location: `BINDIR=$HOME/.local/bin ./install.sh` (or `PREFIX=/opt/tools ./install.sh` → `/opt/tools/bin`).
- Update: `git pull && ./install.sh`
- Remove: `./install.sh --uninstall` (removes only `$BINDIR/endpoint-hunter2`).
- An existing symlink at the destination is replaced by a regular file. If another `endpoint-hunter2` earlier in `PATH` shadows the installed one, the installer warns and lists every copy so you can delete the stale ones yourself.

Manual build for development:

```bash
go build -o endpoint-hunter2 .
go vet ./... && go test ./...
```

## Usage

```text
endpoint-hunter2 [flags] [url...]
```

### Extract from local JS file

```bash
endpoint-hunter2 -js app.js
endpoint-hunter2 -js bundle.js --scope example.com -o endpoints.txt
```

### Fetch mode (URL list)

```bash
cat urls.txt | endpoint-hunter2 --rate 5 --flaresolverr http://127.0.0.1:8191
endpoint-hunter2 -l urls.txt -t 20 -timeout 10
```

### httpx body-reuse mode (recommended for pipelines)

```bash
httpx -l urls.txt -json -irr -silent | endpoint-hunter2 --httpx-json - -k all-urls.txt --scope example.com
```
or from a file:

```bash
httpx -l urls.txt -json -irr -o httpx.jsonl ... 
endpoint-hunter2 --httpx-json httpx.jsonl --scope example.com
```

> `-irr` / `--include-response` makes httpx include the response **body** in its JSON output. The `--httpx-json -` reads JSONL from stdin.

### Pipeline after secrethunter2

```bash
# 1) collect secrets  2) extract endpoints without re-fetching
httpx -l all-urls.txt -json -irr -silent -o httpx.jsonl
secrethunter2 -l all-urls.txt -f http://127.0.0.1:8191 -rate 5 -o secrets
endpoint-hunter2 --httpx-json httpx.jsonl -k all-urls.txt --urls-only |
  httpx -silent | nuclei -t fuzz/
```

### Output formats

```bash
endpoint-hunter2 -js app.js                     # colored table + source refs
endpoint-hunter2 -js app.js --urls-only         # one URL per line (pipe to httpx/nuclei)
endpoint-hunter2 -js app.js --json              # full JSON array
endpoint-hunter2 -js app.js --curl              # ready-to-run curl commands
endpoint-hunter2 -js app.js --fuzz --urls-only  # {param} -> FUZZ
endpoint-hunter2 -js app.js --out-prefix out    # out.txt + out.jsonl + out.curl.sh
```

`--curl` for POST/PUT/PATCH/DELETE auto-builds a FUZZ body. `--body-format json|form|both` controls it.

## Flags

| Flag | Description |
| --- | --- |
| `-l, -list` | File with URLs to scan |
| `-k, -known` | Extra known-endpoints file to filter: full URL, or host+path (host case-insensitive, path case-sensitive; scheme, query, trailing `/`, default port ignored; `host/path` lines without scheme and `url [200]` lines accepted) |
| `-js` | Local JS file to analyze |
| `--httpx-json` | JSONL from `httpx -json -irr` (body-reuse, no fetch). `-` = stdin |
| `-b, -base` | Base URL override for resolving relative paths |
| `--scope` | Only `D` + `*.D` (tanpa flag lain = semua tampil) |
| `--scope-exact D` | Tepat satu host `D` (single-flag; spasi/`=`). Bare `--scope-exact` = modifier exact untuk `--scope`/`-bs` |
| `-bs`, `--base-scope` | Scope otomatis = registrable domain host input (per source record) |
| `-t, -threads` | Concurrency (default 20) |
| `--rate` | Max requests/second (0 = unlimited) |
| `--delay` | ms delay between requests (used only when `--rate` is off) |
| `--flaresolverr` | FlareSolverr URL for Cloudflare/403 handling |
| `-H, -header` | Extra HTTP header `"Name: value"` (repeatable). Sent on every request incl. redirect hops; several `Cookie:` are merged; `Host:` sets the request host; malformed values are reported on stderr |
| `--timeout` | Request timeout seconds (default 7) |
| `-ua` | Custom User-Agent (explicit `-ua` wins over FlareSolverr's UA; `-H "User-Agent: x"` wins over both) |
| `--include-assets` | Include static asset URLs (JS/CSS/images) plus dynamic `import()` chunks, and list `sourceMappingURL` URLs in the URL outputs too (see *Sourcemaps* below) |
| `--include-external` | On by default (redundan; tetap diterima). `--include-external=false` = perilaku strict lama |
| `--urls-only` | Plain URLs, one per line |
| `--json` | JSON output |
| `--curl` | Curl command output |
| `--body-format` | `json` \| `form` \| `both` (default `json`) |
| `--fuzz` | Replace `{param}` with `FUZZ` |
| `--out-prefix` | Write `<p>.txt` (unique absolute URLs) + `<p>.jsonl` (one record per url+method: `url, method, params[], body_params[], interest, source "file:line:col"`, plus `"kind":"sourcemap"` on sourcemap records and `map_source` on endpoints from inline source maps) + `<p>.curl.sh` |
| `-o, -output` | Write output to a file (always written, even when empty). Default/`--urls-only` mode: one absolute URL per line; `--json`/`--curl`: that format |
| `-version` | Print version |
| `-silent` | No banner/progress |
| `-v, -verbose` | Verbose logs (fetch + base URL detection) |
| `--no-color`, `--no-source` | Tweak display |

## How It Works

1. **Input** — URL list, local JS file, stdin, or httpx-json JSONL (streamed; a line too large is skipped and reported instead of stopping the read; bodies are capped at 10 MB; binary `content_type` records are skipped; `final_url` is used as the resolution base when present).
2. **Fetch** *(fetch mode only)* — shared keep-alive transport, redirect cap, FlareSolverr cookie session cache with re-solve on 403/429, response body capped at 10 MB.
3. **Normalize** — safe unescape (`\xHH`, `\uHHHH`; `\/` only inside URL string literals in JS, everywhere in JSON; quotes/newlines are never decoded), HTML entities, `"a"+"b"` joins, one-hop constant propagation, and route reconstruction (`"/api/"+id+"/x"`, `"".concat(e,"/x/")`, `` `${a.id}` `` → `/api/{id}/x`). A position map keeps `source` line:col pointing at the original body.
4. **Extract** — each pattern looks for cheap literal anchors (`strings.Index`) and runs an anchored regex only at those positions. Resolution per finding: HTML → document base (`<base href>`); axios/instance calls → declared `baseURL` (axios-style path join); routes/navigation → page origin; relative paths in JS → application origin (not the JS file's directory), and when the JS is on a CDN, re-attributed to the origin of the HTML page that loads it via `<script src>` in the same input. With `--scope`, an out-of-scope declared/voted base is ignored.
5. **Method & params** — taken only from the call or config object holding the URL (`fetch(url,{method,body})`, `axios.post(url,data,cfg)`, `$.ajax({url,type,data})`, `<form method>`), so params do not leak between calls. Query keys (`params:`) stay in the query; body keys go to `body_params` for body methods. OpenAPI 3 / Swagger 2 specs (JSON or YAML): one record per operation key under each path (`get`, `post`, `put`, `patch`, `delete`, `head`, `options`) with that method; a path without operation keys stays `GET`.
6. **Output** — merged deterministically (input order); one record per explicit method; ranked by interest (token-based: `devices` ≠ `dev`).

Exit codes: `0` success (also when nothing is found), `1` input/output error, `130` interrupted (partial results are still written).

### Sourcemaps

An external `//# sourceMappingURL=app.js.map` (also `//@`, CSS `/*# … */`) is resolved against the JS file's URL and **always recorded**, with or without `--include-assets`, but **never fetched**:

| Output | Default | `--include-assets` |
| --- | --- | --- |
| `--json`, `<p>.jsonl` | record with `"kind":"sourcemap"` (method `GET`) | same |
| table (stdout) | line tagged `[sourcemap]` | same |
| `<p>.txt`, `-o`, `--urls-only`, `--curl`, `<p>.curl.sh` | **not listed** (these lists are fed to fetchers, e.g. `httpx -l`) | listed |

Normal endpoint records have no `kind` field. `-k` known-URL and scope filters apply to sourcemap records as usual. Only `sourceMappingURL` inside a `//#` / `//@` / `/*#` / `/*@` comment counts; `data:` URIs are not recorded as URLs.

**Inline maps** — `//# sourceMappingURL=data:application/json;base64,…` (any charset parameter, e.g. `;charset=utf-8;` / `;charset:utf-8;`) is decoded from the body already in hand (no request) and every `sourcesContent` entry is run through the same extractor, with the same scope/asset/external options. Endpoints found there are normal endpoint records (in every output) with `source` = position of the `data:` URI in the body and an extra `"map_source":"<sources[i]>:<line>:<col>"` (table: `[map …]`). An endpoint also present in the bundle keeps the bundle record. Decoding is capped at 8 MiB of JSON per record (larger payloads are skipped without decoding), and maps inside `sourcesContent` are not decoded again. `fetch("data:…")` is still never an endpoint.

## Notes

- Proxy via `HTTP_PROXY`/`HTTPS_PROXY` env is honored (`ProxyFromEnvironment`).
- Start-of-line comments (`#`) in list files are skipped.
- Not a crawler — feed it pages and JS files; for crawling pair it with a spider (katana, gau, waybackurls, etc.).
- FlareSolverr's own solve request goes from its browser and cannot carry `-H` identity headers; requests made by endpoint-hunter2 always do.
- Regression corpus: `python3 testdata/corpus/gen.py`, run with `--httpx-json testdata/corpus/corpus.jsonl --scope example.com --include-external -k testdata/corpus/known.txt --out-prefix out`, then `python3 testdata/corpus/compare.py out`.