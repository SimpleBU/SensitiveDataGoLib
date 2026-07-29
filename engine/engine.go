// Package engine — ядро детекции: L1 (имена полей), L2 (контекст endpoint),
// L3 (значения). Scan — чистая функция без сетевого и файлового I/O:
// (Inventory, *rules.Set) → *Report. Confidence и риск библиотека не считает —
// только собирает доказательства (MatchedRules, ContextSignals, RiskAttributes).
package engine

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/SimpleBU/SensitiveDataGoLib/model"
	"github.com/SimpleBU/SensitiveDataGoLib/rules"
)

const EngineVersion = "0.2.0"

// Приоритет категорий: при нескольких совпадениях берётся старшая,
// но в MatchedRules сохраняются все сработавшие правила.
var categoryPriority = map[string]int{
	"AUTH": 90, "PAYMENT": 90, "HEALTH": 90,
	"PII_DIRECT": 80, "DYNAMIC": 70, "FINANCIAL": 60,
	"PII_INDIRECT": 50, "BUSINESS": 40, "METADATA": 10,
}

var camelRe = regexp.MustCompile(`([a-z0-9])([A-Z])`)

// NormalizeName: camelCase/PascalCase → snake_case, нижний регистр,
// обрезка служебных префиксов (x-, req_, resp_).
func NormalizeName(s string) string {
	s = camelRe.ReplaceAllString(s, `${1}_${2}`)
	s = strings.ToLower(s)
	for _, p := range []string{"x-", "x_", "req_", "resp_"} {
		s = strings.TrimPrefix(s, p)
	}
	return s
}

// findingID — детерминированный, но непредсказуемый идентификатор:
// hash от полей находки, не инкрементный счётчик.
func findingID(parts ...string) string {
	h := sha256.Sum256([]byte(strings.Join(parts, "|")))
	return hex.EncodeToString(h[:])[:12]
}

// Mask маскирует найденное значение: сырые данные в находку не попадают.
// Для email — вид iv***@ex***.com, для остального — первые/последние 2 символа.
func Mask(s string) string {
	if i := strings.IndexByte(s, '@'); i > 0 {
		local, domain := s[:i], s[i+1:]
		if j := strings.LastIndexByte(domain, '.'); j > 0 {
			return clip(local) + "***@" + clip(domain[:j]) + "***" + domain[j:]
		}
	}
	if len(s) <= 6 {
		return "***"
	}
	return s[:2] + "***" + s[len(s)-2:]
}

func clip(s string) string {
	if len(s) > 2 {
		return s[:2]
	}
	return s
}

type nameMatch struct {
	rule      *rules.Rule
	matchType string
}

// matchName проверяет и оригинальное, и нормализованное имя.
func matchName(name string, rr []*rules.Rule) []nameMatch {
	var out []nameMatch
	norm := NormalizeName(name)
	for _, r := range rr {
		switch {
		case r.Re.MatchString(name):
			out = append(out, nameMatch{r, "exact_name"})
		case norm != name && r.Re.MatchString(norm):
			out = append(out, nameMatch{r, "normalized_name"})
		}
	}
	return out
}

func pickCategory(ms []nameMatch) string {
	best, bestP := "", -1
	for _, m := range ms {
		if m.rule.Category == "" {
			continue
		}
		if p := categoryPriority[m.rule.Category]; p > bestP {
			best, bestP = m.rule.Category, p
		}
	}
	return best
}

// Scan — основной вход движка. Чистая функция: результат воспроизводим,
// одинаковый вход + версия правил → побайтно идентичный список finding_id.
func Scan(inv *model.Inventory, set *rules.Set) *model.Report {
	start := time.Now()
	rep := &model.Report{
		EngineVersion: EngineVersion,
		RulesVersion:  set.Version,
	}
	if inv == nil {
		inv = &model.Inventory{}
	}

	pathRules := set.ByTarget("path")
	classRules := set.ByTarget("class_name")
	importRules := set.ByTarget("import")
	paramRules := set.ByTarget("param_name")
	bodyRules := set.ByTarget("body_field")
	respRules := set.ByTarget("response_field")
	headerRules := set.ByTarget("header")

	for _, ep := range inv.Endpoints {
		// ---------- L2: контекст endpoint ----------
		signalSeen := map[string]bool{}
		var signals []string
		addSignal := func(id string) {
			if !signalSeen[id] {
				signalSeen[id] = true
				signals = append(signals, id)
			}
		}
		attrs := model.RiskAttributes{HTTPMethod: ep.Method}
		type epLevel struct {
			rule *rules.Rule
			mt   string
		}
		var epMatches []epLevel

		for _, r := range pathRules {
			if r.Re.MatchString(ep.Path) {
				addSignal(r.ID)
				applyAttr(&attrs, r.SetsAttribute)
				if r.Category != "" {
					epMatches = append(epMatches, epLevel{r, "path"})
				}
			}
		}
		for _, r := range classRules {
			if ep.HandlerClass != "" && r.Re.MatchString(ep.HandlerClass) {
				addSignal(r.ID)
				applyAttr(&attrs, r.SetsAttribute)
				if r.Category != "" {
					epMatches = append(epMatches, epLevel{r, "class_name"})
				}
			}
		}
		for _, r := range importRules {
			for _, im := range ep.Imports {
				if r.Re.MatchString(im) {
					addSignal(r.ID)
					applyAttr(&attrs, r.SetsAttribute)
					if r.Category != "" {
						epMatches = append(epMatches, epLevel{r, "import"})
					}
					break // один сигнал на правило
				}
			}
		}
		sort.Strings(signals)

		fe := model.FindingEndpoint{
			Method: ep.Method, Path: ep.Path,
			Handler:    strings.TrimSuffix(ep.HandlerClass+"."+ep.HandlerMethod, "."),
			SourceFile: ep.SourceFile, SourceLine: ep.SourceLine,
		}

		// Endpoint-level находки (field = null): одна на категорию,
		// контекстное правило не даёт дублей.
		byCat := map[string][]model.MatchedRule{}
		for _, m := range epMatches {
			byCat[m.rule.Category] = append(byCat[m.rule.Category],
				model.MatchedRule{RuleID: m.rule.ID, MatchType: m.mt})
		}
		for cat, mr := range byCat {
			f := model.Finding{
				FindingID:      findingID(ep.Method, ep.Path, "", cat),
				Endpoint:       fe,
				Field:          nil,
				Category:       cat,
				MatchedRules:   mr,
				ContextSignals: signals,
				RiskAttributes: attrs,
				RulesVersion:   set.Version,
			}
			if cat == "DYNAMIC" {
				f.Recommendations = []string{"runtime_scan_required"}
			}
			rep.Findings = append(rep.Findings, f)
		}

		// ---------- L1: имена полей ----------
		scanFields := func(ff []model.Field, location, direction string, rr []*rules.Rule) {
			for _, fld := range ff {
				a := attrs
				a.Direction = direction

				// Контейнер не проверяется по regex — сразу DYNAMIC.
				if fld.IsContainer {
					rep.Findings = append(rep.Findings, model.Finding{
						FindingID:       findingID(ep.Method, ep.Path, fld.JSONPath+fld.Name, "DYNAMIC"),
						Endpoint:        fe,
						Field:           &model.FindingField{Name: fld.Name, Location: location, JSONPath: fld.JSONPath, Type: fld.Type},
						Category:        "DYNAMIC",
						MatchedRules:    []model.MatchedRule{{RuleID: "type.container", MatchType: "type"}},
						ContextSignals:  signals,
						RiskAttributes:  a,
						RulesVersion:    set.Version,
						Recommendations: []string{"runtime_scan_required"},
					})
					continue
				}

				ms := matchName(fld.Name, rr)
				cat := pickCategory(ms)
				if cat == "" {
					continue
				}
				var mr []model.MatchedRule
				for _, m := range ms {
					mr = append(mr, model.MatchedRule{RuleID: m.rule.ID, MatchType: m.matchType})
				}
				rep.Findings = append(rep.Findings, model.Finding{
					FindingID:      findingID(ep.Method, ep.Path, fld.JSONPath+fld.Name, cat),
					Endpoint:       fe,
					Field:          &model.FindingField{Name: fld.Name, Location: location, JSONPath: fld.JSONPath, Type: fld.Type},
					Category:       cat,
					MatchedRules:   mr,
					ContextSignals: signals,
					RiskAttributes: a,
					RulesVersion:   set.Version,
				})
			}
		}

		scanFields(ep.Params, "param", "request", paramRules)
		scanFields(ep.RequestFields, "request_body", "request", bodyRules)
		scanFields(ep.ResponseFields, "response_body", "response", respRules)
		scanFields(ep.Headers, "header", "request", headerRules)
	}

	// ---------- L3: значения ----------
	valueRules := set.ByTarget("value")
	unresolved := map[string]bool{}
	seen := map[string]bool{}

	scanValue := func(value, context, source string) {
		for _, r := range valueRules {
			pc, ok := resolvePostCheck(r)
			if !ok {
				unresolved[fmt.Sprintf("правило %s: post_check %q не реализован — правило пропущено", r.ID, r.PostCheck)] = true
				continue
			}
			loc := r.Re.FindString(value)
			if loc == "" {
				continue
			}
			if pc != nil && !pc(loc, context) {
				continue
			}
			// Дедупликация: одна находка на пару (правило, источник).
			id := findingID("value", source, r.ID)
			if seen[id] {
				continue
			}
			seen[id] = true
			rep.ValueFindings = append(rep.ValueFindings, model.ValueFinding{
				FindingID:    id,
				Source:       source,
				Category:     r.Category,
				MatchedRules: []model.MatchedRule{{RuleID: r.ID, MatchType: "value"}},
				MaskedValue:  Mask(loc),
				RulesVersion: set.Version,
			})
		}
	}

	// Этап 1: константы кода.
	for _, cd := range inv.ConstDecls {
		scanValue(cd.Expression, cd.Symbol+" "+cd.Expression,
			fmt.Sprintf("const:%s:%s", cd.FilePath, cd.Symbol))
	}
	// Этап 2: runtime-сэмплы (поставляются внешней системой).
	for _, s := range inv.Samples {
		for _, v := range s.Values {
			scanValue(v.Value, v.JSONPath+" "+v.Value,
				fmt.Sprintf("sample:%s %s:%s", s.Method, s.Path, v.JSONPath))
		}
	}

	for msg := range unresolved {
		rep.Diagnostics = append(rep.Diagnostics, msg)
	}
	sort.Strings(rep.Diagnostics)

	// ---------- summary ----------
	rep.Summary = model.Summary{
		Endpoints:     len(inv.Endpoints),
		Findings:      len(rep.Findings),
		ValueFindings: len(rep.ValueFindings),
		ByCategory:    map[string]int{},
	}
	for _, f := range rep.Findings {
		rep.Summary.ByCategory[f.Category]++
	}
	for _, f := range rep.ValueFindings {
		rep.Summary.ByCategory[f.Category]++
	}
	rep.Summary.DurationMillis = time.Since(start).Milliseconds()

	// Детерминированный, человеко-читаемый порядок находок:
	// путь → метод → endpoint-level раньше полей → jsonPath/имя → категория.
	sort.Slice(rep.Findings, func(i, j int) bool {
		return findingSortKey(rep.Findings[i]) < findingSortKey(rep.Findings[j])
	})
	sort.Slice(rep.ValueFindings, func(i, j int) bool {
		a, b := rep.ValueFindings[i], rep.ValueFindings[j]
		if a.Source != b.Source {
			return a.Source < b.Source
		}
		return a.FindingID < b.FindingID
	})
	return rep
}

func findingSortKey(f model.Finding) string {
	fieldKey := ""
	if f.Field != nil {
		fieldKey = f.Field.JSONPath + f.Field.Name
		if fieldKey == "" {
			fieldKey = " "
		}
	}
	return f.Endpoint.Path + "\x00" + f.Endpoint.Method + "\x00" + fieldKey + "\x00" + f.Category + "\x00" + f.FindingID
}

func applyAttr(a *model.RiskAttributes, attr string) {
	switch attr {
	case "is_admin_path":
		a.IsAdminPath = true
	case "is_bulk_operation":
		a.IsBulkOperation = true
	}
}
