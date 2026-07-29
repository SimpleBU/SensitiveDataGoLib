package parser

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
)

func TestLoadRouteCandidatesSample(t *testing.T) {
	inv, err := LoadRouteCandidates("../testdata/fixtures/inventory-sample.json")
	if err != nil {
		t.Fatal(err)
	}
	if len(inv.Endpoints) != 4 {
		t.Fatalf("endpoints = %d, want 4", len(inv.Endpoints))
	}

	found := false
	for _, ep := range inv.Endpoints {
		if ep.Method == "POST" && ep.Path == "/v1/users" {
			found = true
			byName := map[string]struct {
				jp        string
				container bool
			}{}
			for _, f := range ep.RequestFields {
				byName[f.Name] = struct {
					jp        string
					container bool
				}{f.JSONPath, f.IsContainer}
			}
			// Вложенное поле: доступны и короткое имя, и полный путь.
			if got := byName["login"]; got.jp != "$.body.profile.login" {
				t.Errorf("login jsonPath = %q", got.jp)
			}
			// Контейнер получает флаг.
			if !byName["attributes"].container {
				t.Error("attributes должен быть контейнером")
			}
			if byName["email"].container {
				t.Error("email не контейнер")
			}
		}
	}
	if !found {
		t.Fatal("endpoint POST /v1/users не найден")
	}
	if len(inv.ConstDecls) != 3 {
		t.Errorf("const_decls = %d, want 3", len(inv.ConstDecls))
	}
}

// Endpoint с неполными данными принимается без ошибки.
func TestPartialEndpoint(t *testing.T) {
	data := []byte(`{
		"version": "1.0.0",
		"route_candidates": {
			"X": {"resolved": {"r": {"http_method": "GET", "path": {"template": "/ping"}}}}
		}
	}`)
	inv, err := ParseRouteCandidates(data)
	if err != nil {
		t.Fatal(err)
	}
	if len(inv.Endpoints) != 1 || inv.Endpoints[0].Path != "/ping" {
		t.Fatalf("endpoint с неполными данными должен приниматься: %+v", inv.Endpoints)
	}
}

// Аномальный вход: схема глубиной 300 уровней — без паники, хвост помечается контейнером.
func TestDeepSchemaNoPanic(t *testing.T) {
	inner := `{"kind":"primitive","title":"string"}`
	for i := 0; i < 300; i++ {
		inner = fmt.Sprintf(`{"kind":"object","properties":[{"name":"lvl%d","value_type":%s}]}`, i, inner)
	}
	doc := fmt.Sprintf(`{
		"version": "1.0.0",
		"route_candidates": {
			"Deep": {"resolved": {"r": {
				"http_method": "POST",
				"path": {"template": "/deep"},
				"request_body": {"parts": [{"name": "body", "value_type": %s}]}
			}}}
		}
	}`, inner)
	if !json.Valid([]byte(doc)) {
		t.Fatal("сгенерирован невалидный JSON")
	}
	inv, err := ParseRouteCandidates([]byte(doc))
	if err != nil {
		t.Fatal(err)
	}
	if len(inv.Endpoints) != 1 {
		t.Fatal("endpoint должен создаться")
	}
	fields := inv.Endpoints[0].RequestFields
	if len(fields) == 0 {
		t.Fatal("поля должны создаться")
	}
	last := fields[len(fields)-1]
	if !last.IsContainer {
		t.Error("хвост сверхглубокой схемы должен помечаться контейнером")
	}
	if !strings.HasPrefix(last.JSONPath, "$.body.") {
		t.Errorf("jsonPath = %q", last.JSONPath)
	}
}
