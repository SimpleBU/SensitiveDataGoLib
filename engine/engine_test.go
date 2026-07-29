package engine

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/SimpleBU/SensitiveDataGoLib/model"
	"github.com/SimpleBU/SensitiveDataGoLib/parser"
	"github.com/SimpleBU/SensitiveDataGoLib/rules"
)

const fixturesDir = "../testdata/fixtures/rules-minimal"

func loadSet(t *testing.T) *rules.Set {
	t.Helper()
	set, err := rules.LoadDir(fixturesDir)
	if err != nil {
		t.Fatalf("загрузка фикстур: %v", err)
	}
	return set
}

func fieldFinding(rep *model.Report, name string) *model.Finding {
	for i := range rep.Findings {
		if f := rep.Findings[i]; f.Field != nil && f.Field.Name == name {
			return &rep.Findings[i]
		}
	}
	return nil
}

func TestNormalizeName(t *testing.T) {
	cases := map[string]string{
		"candidateUserId":   "candidate_user_id",
		"CANDIDATE_USER_ID": "candidate_user_id",
		"candidate_user_id": "candidate_user_id",
		"X-Request-Id":      "request-id",
		"userEmail":         "user_email",
		"ФИО":               "фио",
	}
	for in, want := range cases {
		if got := NormalizeName(in); got != want {
			t.Errorf("NormalizeName(%q) = %q, want %q", in, got, want)
		}
	}
}

// SDD-ENG-3.1: разные написания имени находятся одним правилом.
func TestNameNormalizationMatching(t *testing.T) {
	set := loadSet(t)
	for _, name := range []string{"candidateUserId", "candidate_user_id", "CANDIDATE_USER_ID"} {
		inv := &model.Inventory{Endpoints: []model.Endpoint{{
			Method: "GET", Path: "/v1/items",
			Params: []model.Field{{Name: name, In: "query"}},
		}}}
		rep := Scan(inv, set)
		f := fieldFinding(rep, name)
		if f == nil {
			t.Fatalf("%s: находка не создана", name)
		}
		if f.Category != "PII_INDIRECT" || f.MatchedRules[0].RuleID != "t1.candidate" {
			t.Errorf("%s: ожидалось PII_INDIRECT/t1.candidate, получено %s/%v", name, f.Category, f.MatchedRules)
		}
	}
}

// SDD-ENG-3.2: email в ответе — PII_DIRECT, direction=response.
func TestResponseFieldDirection(t *testing.T) {
	set := loadSet(t)
	inv := &model.Inventory{Endpoints: []model.Endpoint{{
		Method: "GET", Path: "/v1/items",
		ResponseFields: []model.Field{{Name: "email", In: "body", JSONPath: "$.email"}},
	}}}
	rep := Scan(inv, set)
	f := fieldFinding(rep, "email")
	if f == nil {
		t.Fatal("находка email не создана")
	}
	if f.Category != "PII_DIRECT" {
		t.Errorf("категория = %s, want PII_DIRECT", f.Category)
	}
	if f.RiskAttributes.Direction != "response" {
		t.Errorf("direction = %s, want response", f.RiskAttributes.Direction)
	}
	if f.Field.Location != "response_body" {
		t.Errorf("location = %s, want response_body", f.Field.Location)
	}
}

// SDD-ENG-3.3: приоритет категорий; все сработавшие правила сохраняются.
func TestCategoryPriorityKeepsAllRules(t *testing.T) {
	set := loadSet(t)
	inv := &model.Inventory{Endpoints: []model.Endpoint{{
		Method: "POST", Path: "/v1/items",
		RequestFields: []model.Field{{Name: "login", In: "body", JSONPath: "$.login"}},
	}}}
	rep := Scan(inv, set)
	f := fieldFinding(rep, "login")
	if f == nil {
		t.Fatal("находка login не создана")
	}
	if f.Category != "AUTH" {
		t.Errorf("категория = %s, want AUTH (приоритет над PII_INDIRECT)", f.Category)
	}
	ids := map[string]bool{}
	for _, m := range f.MatchedRules {
		ids[m.RuleID] = true
	}
	if !ids["t1.login.auth"] || !ids["t1.login.ind"] {
		t.Errorf("в MatchedRules должны быть оба правила, есть %v", f.MatchedRules)
	}
}

// SDD-ENG-3.4/3.5: нечувствительные поля и ловушки не дают находок.
func TestTrapsNoFindings(t *testing.T) {
	set := loadSet(t)
	inv := &model.Inventory{Endpoints: []model.Endpoint{{
		Method: "GET", Path: "/v1/items",
		Params: []model.Field{
			{Name: "status"}, {Name: "priority"}, {Name: "version"},
			{Name: "emailTemplate"}, {Name: "price"}, // t1.disabled выключено
		},
	}}}
	rep := Scan(inv, set)
	if len(rep.Findings) != 0 {
		t.Errorf("ловушки дали находки: %+v", rep.Findings)
	}
}

func TestCyrillicFieldName(t *testing.T) {
	set := loadSet(t)
	inv := &model.Inventory{Endpoints: []model.Endpoint{{
		Method: "POST", Path: "/v1/items",
		RequestFields: []model.Field{{Name: "ФИО", JSONPath: "$.фио"}},
	}}}
	rep := Scan(inv, set)
	f := fieldFinding(rep, "ФИО")
	if f == nil || f.Category != "PII_DIRECT" {
		t.Fatalf("кириллическое поле должно найтись как PII_DIRECT: %+v", f)
	}
}

// SDD-ENG-4: endpoint-level находка (field=null), сигналы, атрибуты.
func TestEndpointLevelFindingAndSignals(t *testing.T) {
	set := loadSet(t)
	inv := &model.Inventory{Endpoints: []model.Endpoint{{
		Method: "GET", Path: "/v1/users/{id}",
		HandlerClass:   "UserController",
		ResponseFields: []model.Field{{Name: "email", JSONPath: "$.email"}},
	}}}
	rep := Scan(inv, set)

	var epLevel *model.Finding
	for i := range rep.Findings {
		if rep.Findings[i].Field == nil {
			epLevel = &rep.Findings[i]
		}
	}
	if epLevel == nil {
		t.Fatal("endpoint-level находка не создана")
	}
	if epLevel.Category != "PII_DIRECT" {
		t.Errorf("категория endpoint-level = %s", epLevel.Category)
	}
	if len(epLevel.MatchedRules) != 2 { // t2.path.users + t2.class.users, без дублей
		t.Errorf("ожидалось 2 сработавших правила, есть %v", epLevel.MatchedRules)
	}

	f := fieldFinding(rep, "email")
	if f == nil {
		t.Fatal("полевая находка email не создана")
	}
	sig := strings.Join(f.ContextSignals, ",")
	if !strings.Contains(sig, "t2.path.users") || !strings.Contains(sig, "t2.class.users") {
		t.Errorf("контекстные сигналы L2 должны попасть в полевую находку: %v", f.ContextSignals)
	}
}

func TestVariablesDynamicRecommendation(t *testing.T) {
	set := loadSet(t)
	inv := &model.Inventory{Endpoints: []model.Endpoint{{
		Method: "GET", Path: "/v1/tasks/{id}/variables",
	}}}
	rep := Scan(inv, set)
	if len(rep.Findings) != 1 {
		t.Fatalf("ожидалась 1 находка, есть %d", len(rep.Findings))
	}
	f := rep.Findings[0]
	if f.Category != "DYNAMIC" || f.Field != nil {
		t.Errorf("ожидалась endpoint-level DYNAMIC, есть %+v", f)
	}
	if len(f.Recommendations) == 0 || f.Recommendations[0] != "runtime_scan_required" {
		t.Errorf("нет рекомендации runtime_scan_required: %v", f.Recommendations)
	}
}

// SDD-ENG-4.3: sets_attribute проставляет признаки, не создавая находок.
func TestSetsAttribute(t *testing.T) {
	set := loadSet(t)
	inv := &model.Inventory{Endpoints: []model.Endpoint{{
		Method: "POST", Path: "/admin/tasks/search",
		Params: []model.Field{{Name: "login", In: "query"}},
	}}}
	rep := Scan(inv, set)
	f := fieldFinding(rep, "login")
	if f == nil {
		t.Fatal("находка login не создана")
	}
	if !f.RiskAttributes.IsAdminPath {
		t.Error("is_admin_path должен быть true")
	}
	if !f.RiskAttributes.IsBulkOperation {
		t.Error("is_bulk_operation должен быть true")
	}
	// attribute-only правила не дают endpoint-level находок
	for _, ff := range rep.Findings {
		if ff.Field == nil {
			t.Errorf("attribute-only правило создало endpoint-level находку: %+v", ff)
		}
	}
}

func TestImportSignal(t *testing.T) {
	set := loadSet(t)
	inv := &model.Inventory{Endpoints: []model.Endpoint{{
		Method: "GET", Path: "/v1/items",
		Imports: []string{"java.util.List", "test.auth.Client"},
	}}}
	rep := Scan(inv, set)
	if len(rep.Findings) != 1 || rep.Findings[0].Category != "AUTH" || rep.Findings[0].Field != nil {
		t.Fatalf("ожидалась endpoint-level AUTH по импорту: %+v", rep.Findings)
	}
}

// Похожие, но невинные пути не срабатывают.
func TestSimilarPathsNoMatch(t *testing.T) {
	set := loadSet(t)
	inv := &model.Inventory{Endpoints: []model.Endpoint{
		{Method: "GET", Path: "/userscore"},
		{Method: "GET", Path: "/variance"},
	}}
	rep := Scan(inv, set)
	if len(rep.Findings) != 0 {
		t.Errorf("похожие пути не должны срабатывать: %+v", rep.Findings)
	}
}

// Контейнер не проверяется по regex — сразу DYNAMIC + runtime_scan_required.
func TestContainerDynamic(t *testing.T) {
	set := loadSet(t)
	inv := &model.Inventory{Endpoints: []model.Endpoint{{
		Method: "POST", Path: "/v1/items",
		RequestFields: []model.Field{{Name: "payload", JSONPath: "$.payload", Type: "Map", IsContainer: true}},
	}}}
	rep := Scan(inv, set)
	f := fieldFinding(rep, "payload")
	if f == nil {
		t.Fatal("контейнер должен дать находку")
	}
	if f.Category != "DYNAMIC" {
		t.Errorf("категория = %s, want DYNAMIC", f.Category)
	}
	if len(f.Recommendations) == 0 || f.Recommendations[0] != "runtime_scan_required" {
		t.Errorf("нет рекомендации runtime_scan_required: %v", f.Recommendations)
	}
}

// Заголовок с обрезкой префикса x-.
func TestHeaderNormalization(t *testing.T) {
	set := loadSet(t)
	inv := &model.Inventory{Endpoints: []model.Endpoint{{
		Method:  "GET",
		Path:    "/v1/items",
		Headers: []model.Field{{Name: "X-Authorization", In: "header"}},
	}}}
	rep := Scan(inv, set)
	f := fieldFinding(rep, "X-Authorization")
	if f == nil || f.Category != "AUTH" {
		t.Fatalf("заголовок X-Authorization должен найтись как AUTH: %+v", f)
	}
	if f.MatchedRules[0].MatchType != "normalized_name" {
		t.Errorf("match_type = %s, want normalized_name", f.MatchedRules[0].MatchType)
	}
}

// SDD-ENG-5.1: побайтная воспроизводимость списка finding_id.
func TestDeterminism(t *testing.T) {
	set := loadSet(t)
	inv, err := parser.LoadRouteCandidates("../testdata/fixtures/inventory-sample.json")
	if err != nil {
		t.Fatal(err)
	}
	a := Scan(inv, set)
	b := Scan(inv, set)

	ids := func(r *model.Report) string {
		var sb strings.Builder
		for _, f := range r.Findings {
			sb.WriteString(f.FindingID + "\n")
		}
		for _, f := range r.ValueFindings {
			sb.WriteString(f.FindingID + "\n")
		}
		return sb.String()
	}
	if ids(a) != ids(b) {
		t.Error("два запуска дали разные списки finding_id")
	}
}

// SDD-ENG-5.2: переименование поля меняет id, смена набора правил при той же категории — нет.
func TestFindingIDStability(t *testing.T) {
	set := loadSet(t)
	mk := func(name string) *model.Report {
		return Scan(&model.Inventory{Endpoints: []model.Endpoint{{
			Method: "GET", Path: "/v1/items",
			ResponseFields: []model.Field{{Name: name, JSONPath: "$." + name}},
		}}}, set)
	}
	a := mk("email")
	b := mk("userEmail")
	if a.Findings[0].FindingID == b.Findings[0].FindingID {
		t.Error("переименование поля должно менять finding_id")
	}
}

// Скан по фикстурной инвентаризации: сквозная проверка parser + engine.
func TestScanSampleInventory(t *testing.T) {
	set := loadSet(t)
	inv, err := parser.LoadRouteCandidates("../testdata/fixtures/inventory-sample.json")
	if err != nil {
		t.Fatal(err)
	}
	rep := Scan(inv, set)

	if rep.Summary.Endpoints != 4 {
		t.Errorf("endpoints = %d, want 4", rep.Summary.Endpoints)
	}
	// Вложенное поле login: доступны короткое имя и полный путь.
	f := fieldFinding(rep, "login")
	if f == nil {
		t.Fatal("вложенное поле login должно найтись")
	}
	if f.Field.JSONPath != "$.body.profile.login" {
		t.Errorf("jsonPath = %s", f.Field.JSONPath)
	}
	// Контейнер attributes → DYNAMIC.
	fa := fieldFinding(rep, "attributes")
	if fa == nil || fa.Category != "DYNAMIC" {
		t.Fatalf("контейнер attributes должен быть DYNAMIC: %+v", fa)
	}
	// Константы: email найден, карта прошла Луна, BUILD_NUMBER не дал ИНН-находку.
	bySource := map[string]model.ValueFinding{}
	for _, vf := range rep.ValueFindings {
		bySource[vf.Source] = vf
	}
	if vf, ok := bySource["const:src/Config.java:SUPPORT_EMAIL"]; !ok {
		t.Error("email-константа должна дать находку")
	} else if strings.Contains(vf.MaskedValue, "support@example.com") {
		t.Error("сырое значение не должно попадать в находку")
	}
	if _, ok := bySource["const:src/TestData.java:TEST_CARD"]; !ok {
		t.Error("карта с валидной Luhn должна дать находку")
	}
	if _, ok := bySource["const:src/Version.java:BUILD_NUMBER"]; ok {
		t.Error("10 цифр без ИНН-контекста не должны давать находку")
	}
}

// L3: Луна/checksum-валидация и дедупликация.
func TestValueScanPostChecks(t *testing.T) {
	set := loadSet(t)
	inv := &model.Inventory{ConstDecls: []model.ConstDecl{
		{Symbol: "CARD_OK", FilePath: "a.go", Expression: `"4242 4242 4242 4242"`},
		{Symbol: "CARD_BAD", FilePath: "a.go", Expression: `"4242 4242 4242 4243"`},
		{Symbol: "INN_OK", FilePath: "b.go", Expression: `"7707083893"`},
		{Symbol: "INN_BAD", FilePath: "b.go", Expression: `"7707083894"`},
		{Symbol: "SNILS_OK", FilePath: "c.go", Expression: `"112-233-445 95"`},
		{Symbol: "SNILS_BAD", FilePath: "c.go", Expression: `"111-111-111 11"`},
		{Symbol: "IBAN_OK", FilePath: "d.go", Expression: `"DE89370400440532013000"`},
		{Symbol: "IBAN_BAD", FilePath: "d.go", Expression: `"DE00370400440532013000"`},
		{Symbol: "IP_PUBLIC", FilePath: "e.go", Expression: `"8.8.8.8"`},
		{Symbol: "IP_PRIVATE", FilePath: "e.go", Expression: `"192.168.1.1"`},
		// дубль: одна находка на пару (правило, источник)
		{Symbol: "TWO_EMAILS", FilePath: "f.go", Expression: `"a@example.com b@example.com"`},
	}}
	rep := Scan(inv, set)

	got := map[string]bool{}
	for _, vf := range rep.ValueFindings {
		got[vf.Source+"|"+vf.MatchedRules[0].RuleID] = true
	}
	want := []string{
		"const:a.go:CARD_OK|t3.card",
		"const:b.go:INN_OK|t3.inn",
		"const:c.go:SNILS_OK|t3.snils",
		"const:d.go:IBAN_OK|t3.iban",
		"const:e.go:IP_PUBLIC|t3.ip",
		"const:f.go:TWO_EMAILS|t3.email",
	}
	for _, w := range want {
		if !got[w] {
			t.Errorf("ожидалась находка %s; есть: %v", w, keys(got))
		}
	}
	for _, bad := range []string{"CARD_BAD", "INN_BAD", "SNILS_BAD", "IBAN_BAD", "IP_PRIVATE"} {
		for k := range got {
			if strings.Contains(k, bad) {
				t.Errorf("невалидное значение %s дало находку", bad)
			}
		}
	}
	// Дедупликация: TWO_EMAILS — ровно одна находка по t3.email.
	n := 0
	for _, vf := range rep.ValueFindings {
		if vf.Source == "const:f.go:TWO_EMAILS" {
			n++
		}
	}
	if n != 1 {
		t.Errorf("дедупликация: ожидалась 1 находка, есть %d", n)
	}
}

// Нереализованный post_check: правило пропускается, факт виден в Diagnostics.
func TestUnresolvedPostCheck(t *testing.T) {
	set := loadSet(t)
	inv := &model.Inventory{ConstDecls: []model.ConstDecl{
		{Symbol: "ORDER", FilePath: "o.go", Expression: `"ORDER-123456"`},
	}}
	rep := Scan(inv, set)
	if len(rep.ValueFindings) != 0 {
		t.Errorf("правило с нереализованным post_check не должно давать находок: %+v", rep.ValueFindings)
	}
	found := false
	for _, d := range rep.Diagnostics {
		if strings.Contains(d, "t3.unknown_check") {
			found = true
		}
	}
	if !found {
		t.Errorf("пропуск правила должен попасть в Diagnostics: %v", rep.Diagnostics)
	}
}

// L3 этап 2: сэмплы принимаются тем же контрактом, значения маскируются.
func TestSampleScan(t *testing.T) {
	set := loadSet(t)
	inv := &model.Inventory{Samples: []model.Sample{{
		Method: "GET", Path: "/v1/tasks/{id}/variables", Direction: "response",
		Values: []model.SampleValue{
			{JSONPath: "$.customerData.email", Value: "ivan@example.com"},
			{JSONPath: "$.count", Value: "42"},
		},
	}}}
	rep := Scan(inv, set)
	if len(rep.ValueFindings) != 1 {
		t.Fatalf("ожидалась 1 находка по сэмплу, есть %d", len(rep.ValueFindings))
	}
	vf := rep.ValueFindings[0]
	if vf.Source != "sample:GET /v1/tasks/{id}/variables:$.customerData.email" {
		t.Errorf("source = %s", vf.Source)
	}
	if strings.Contains(vf.MaskedValue, "ivan@example.com") {
		t.Error("сырое значение не должно сохраняться")
	}
	if vf.MaskedValue != "iv***@ex***.com" {
		t.Errorf("маска = %s, want iv***@ex***.com", vf.MaskedValue)
	}
}

// Контракт безопасности: в сериализованной находке нет текстов паттернов.
func TestNoPatternsInReport(t *testing.T) {
	set := loadSet(t)
	inv, err := parser.LoadRouteCandidates("../testdata/fixtures/inventory-sample.json")
	if err != nil {
		t.Fatal(err)
	}
	rep := Scan(inv, set)
	data, err := json.Marshal(rep)
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range set.Rules {
		if len(r.Pattern) > 8 && strings.Contains(string(data), r.Pattern) {
			t.Errorf("текст паттерна %s попал в отчёт", r.ID)
		}
	}
}

// Устойчивость: глубокая вложенность и очень длинные имена — без паники и зависания.
func TestRobustnessDeepAndLong(t *testing.T) {
	set := loadSet(t)
	longName := strings.Repeat("very_long_field_name_", 500) // ~10 000 символов
	deepPath := "$"
	for i := 0; i < 150; i++ {
		deepPath += ".level"
	}
	inv := &model.Inventory{Endpoints: []model.Endpoint{{
		Method: "POST", Path: "/v1/items",
		RequestFields: []model.Field{
			{Name: longName, JSONPath: "$.a"},
			{Name: "email", JSONPath: deepPath + ".email"},
		},
	}}}
	rep := Scan(inv, set) // не должно паниковать/зависать
	if fieldFinding(rep, "email") == nil {
		t.Error("глубоко вложенное поле email должно найтись")
	}
}

func TestMask(t *testing.T) {
	cases := map[string]string{
		"ivan@example.com":    "iv***@ex***.com",
		"4242 4242 4242 4242": "42***42",
		"short":               "***",
	}
	for in, want := range cases {
		if got := Mask(in); got != want {
			t.Errorf("Mask(%q) = %q, want %q", in, got, want)
		}
	}
}

func keys(m map[string]bool) []string {
	var out []string
	for k := range m {
		out = append(out, k)
	}
	return out
}
