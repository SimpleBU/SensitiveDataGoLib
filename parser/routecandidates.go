// Package parser — адаптеры входных форматов: преобразование инвентаризации
// route_candidates v1.0.0 во входную модель движка (роль Parser/Normalizer).
// Другие источники (OpenAPI и т.п.) реализуются как аналогичные адаптеры,
// собирающие model.Inventory.
package parser

import (
	"encoding/json"
	"os"
	"strings"

	"github.com/SimpleBU/SensitiveDataGoLib/model"
)

// maxFlattenDepth ограничивает разворачивание вложенных схем: всё глубже
// помечается контейнером (руками такие схемы не описывают — это аномалия входа).
const maxFlattenDepth = 200

type rcFile struct {
	Version         string                 `json:"version"`
	RouteCandidates map[string]rcCandidate `json:"route_candidates"`
	ConstDecls      []rcConstDecl          `json:"const_decls"`
}

type rcConstDecl struct {
	Symbol     string `json:"symbol"`
	FilePath   string `json:"file_path"`
	Expression string `json:"expression"`
}

type rcCandidate struct {
	FilePath    string `json:"file_path"`
	HandlerHint struct {
		Container string `json:"container"`
		Name      string `json:"name"`
	} `json:"handler_hint"`
	ContextHint struct {
		Imports []string `json:"imports"`
	} `json:"context_hint"`
	Location struct {
		Start struct {
			Row int `json:"row"`
		} `json:"start"`
	} `json:"location"`
	Resolved map[string]rcResolved `json:"resolved"`
}

type rcResolved struct {
	HTTPMethod string `json:"http_method"`
	Path       struct {
		Template   string `json:"template"`
		Normalized string `json:"normalized"`
	} `json:"path"`
	Parameters []struct {
		Name      string `json:"name"`
		In        string `json:"in"`
		ValueType rcType `json:"value_type"`
	} `json:"parameters"`
	RequestBody *struct {
		Parts []struct {
			Name      string `json:"name"`
			ValueType rcType `json:"value_type"`
		} `json:"parts"`
	} `json:"request_body"`
}

type rcType struct {
	Kind       string  `json:"kind"` // primitive | object | array | unknown
	Title      string  `json:"title"`
	Items      *rcType `json:"items"`
	Properties []struct {
		Name      string `json:"name"`
		ValueType rcType `json:"value_type"`
	} `json:"properties"`
}

func (t *rcType) isContainer() bool {
	if t == nil {
		return false
	}
	switch strings.ToLower(t.Kind) {
	case "unknown", "object_any", "map":
		return true
	}
	switch strings.ToLower(t.Title) {
	case "object", "map", "jsonnode", "any":
		return true
	}
	return false
}

// flatten разворачивает вложенные объекты в плоский список полей: доступно
// и короткое имя поля, и полный jsonPath.
func flatten(name string, t rcType, prefix string, depth int, out *[]model.Field) {
	jp := prefix + "." + name
	if t.Kind == "object" && len(t.Properties) > 0 && depth < maxFlattenDepth {
		for _, p := range t.Properties {
			flatten(p.Name, p.ValueType, jp, depth+1, out)
		}
		return
	}
	typ := t.Title
	if typ == "" {
		typ = t.Kind
	}
	*out = append(*out, model.Field{
		Name: name, In: "body", JSONPath: jp, Type: typ,
		IsContainer: t.isContainer() || depth >= maxFlattenDepth,
	})
}

// ParseRouteCandidates строит Inventory из содержимого файла инвентаризации.
func ParseRouteCandidates(data []byte) (*model.Inventory, error) {
	var f rcFile
	if err := json.Unmarshal(data, &f); err != nil {
		return nil, err
	}

	inv := &model.Inventory{}
	for _, cand := range f.RouteCandidates {
		for _, res := range cand.Resolved {
			p := res.Path.Normalized
			if p == "" {
				p = res.Path.Template
			}
			ep := model.Endpoint{
				Method:        res.HTTPMethod,
				Path:          p,
				HandlerClass:  cand.HandlerHint.Container,
				HandlerMethod: cand.HandlerHint.Name,
				Imports:       cand.ContextHint.Imports,
				SourceFile:    cand.FilePath,
				SourceLine:    cand.Location.Start.Row,
			}
			for _, prm := range res.Parameters {
				typ := prm.ValueType.Title
				if typ == "" {
					typ = prm.ValueType.Kind
				}
				ep.Params = append(ep.Params, model.Field{
					Name: prm.Name, In: prm.In, Type: typ,
					IsContainer: prm.ValueType.isContainer(),
				})
			}
			if res.RequestBody != nil {
				for _, part := range res.RequestBody.Parts {
					if part.ValueType.Kind == "object" && len(part.ValueType.Properties) > 0 {
						for _, prop := range part.ValueType.Properties {
							flatten(prop.Name, prop.ValueType, "$."+part.Name, 1, &ep.RequestFields)
						}
					} else {
						ep.RequestFields = append(ep.RequestFields, model.Field{
							Name: part.Name, In: "body", JSONPath: "$." + part.Name,
							IsContainer: part.ValueType.isContainer(),
						})
					}
				}
			}
			inv.Endpoints = append(inv.Endpoints, ep)
		}
	}
	for _, cd := range f.ConstDecls {
		inv.ConstDecls = append(inv.ConstDecls, model.ConstDecl(cd))
	}
	return inv, nil
}

// LoadRouteCandidates читает файл инвентаризации и строит Inventory.
func LoadRouteCandidates(path string) (*model.Inventory, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return ParseRouteCandidates(data)
}
