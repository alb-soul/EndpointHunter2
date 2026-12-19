package main

import (
	"reflect"
	"testing"
)

// Butir 15: spec OpenAPI 3 / Swagger 2 — method dari kunci di bawah tiap path.
// Satu record per method (eksplisit); path tanpa kunci method tetap GET default.

func TestSpecMethodsSwagger2JSON(t *testing.T) {
	spec := `{"swagger": "2.0", "basePath": "/", "paths": {
  "/sm/users/{id}": {
    "parameters": [{"name": "id", "in": "path"}],
    "get": {"summary": "read"},
    "put": {"summary": "update"},
    "delete": {"summary": "remove"}
  },
  "/sm/pets": {
    "post": {"parameters": [{"in": "body", "schema": {"properties": {"get": {"type": "string"}, "patch": {}}}}]},
    "head": {}, "options": {}
  },
  "/sm/health": {"summary": "no method keys"},
  "/sm/ref": {"$ref": "#/x-paths/ref"}
}}`
	eps, _, _ := extractEndpoints(spec, "https://h.test/sm/swagger.json", "https://h.test/sm/swagger.json", "", false, true)
	for u, want := range map[string][]string{
		"https://h.test/sm/users/{id}": {"GET", "PUT", "DELETE"},
		// "get"/"patch" bersarang di schema BUKAN method path item
		"https://h.test/sm/pets":   {"POST", "HEAD", "OPTIONS"},
		"https://h.test/sm/health": {"GET"},
		"https://h.test/sm/ref":    {"GET"},
	} {
		if got := methodsFor(eps, u); !reflect.DeepEqual(got, want) {
			t.Errorf("%s: methods=%v want %v", u, got, want)
		}
	}
	m := epsByURL(eps)
	if m["https://h.test/sm/health"].MethodExplicit {
		t.Errorf("/sm/health tanpa kunci method harus GET default (non-eksplisit)")
	}
	if !m["https://h.test/sm/pets"].MethodExplicit {
		t.Errorf("/sm/pets method harus eksplisit")
	}
}

func TestSpecMethodsOpenAPI3YAML(t *testing.T) {
	spec := "openapi: 3.0.3\n" +
		"info:\n  title: t\n" +
		"paths:\n" +
		"  /sm/y/items:\n" +
		"    get:\n" +
		"      summary: list\n" +
		"    # komentar\n" +
		"    post:\n" +
		"      requestBody:\n" +
		"        content: {}\n" +
		"  /sm/y/items/{id}:\n" +
		"    parameters:\n" +
		"      - name: id\n" +
		"        in: path\n" +
		"    delete:\n" +
		"      responses: {}\n" +
		"  /sm/y/plain:\n" +
		"    summary: none\n" +
		"components: {}\n"
	eps, _, _ := extractEndpoints(spec, "https://h.test/sm/openapi.yaml", "https://h.test/sm/openapi.yaml", "", false, true)
	for u, want := range map[string][]string{
		"https://h.test/sm/y/items":      {"GET", "POST"},
		"https://h.test/sm/y/items/{id}": {"DELETE"},
		"https://h.test/sm/y/plain":      {"GET"},
	} {
		if got := methodsFor(eps, u); !reflect.DeepEqual(got, want) {
			t.Errorf("%s: methods=%v want %v", u, got, want)
		}
	}
}

// Bukan spec (tanpa kunci openapi/swagger): perilaku lama — GET default.
func TestSpecMethodsNonSpecUnchanged(t *testing.T) {
	js := `{"routes": {"/sm/n/admin": {"post": 1}}}`
	eps, _, _ := extractEndpoints(js, "https://h.test/sm/routes.json", "https://h.test/sm/routes.json", "", false, true)
	got := methodsFor(eps, "https://h.test/sm/n/admin")
	if !reflect.DeepEqual(got, []string{"GET"}) {
		t.Errorf("non-spec methods=%v want [GET]", got)
	}
	if e := epsByURL(eps)["https://h.test/sm/n/admin"]; e.MethodExplicit {
		t.Errorf("non-spec method tidak boleh eksplisit")
	}
}
