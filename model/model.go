// Package model — входной и выходной контракты движка (SDD-ENG-1, SDD-ENG-5).
//
// Имена полей зафиксированы как контракт для внешних потребителей
// (систем расчёта confidence и риска) — менять их нельзя, расширять можно.
package model

// Field — параметр или поле запроса/ответа.
type Field struct {
	Name        string `json:"name"`
	In          string `json:"in,omitempty"`        // path | query | header | body
	JSONPath    string `json:"json_path,omitempty"` // $.customer.email
	Type        string `json:"type,omitempty"`
	IsContainer bool   `json:"is_container,omitempty"` // Object / Map / unknown — требует L3/runtime анализа
}

// Endpoint — нормализованное описание одного API endpoint.
type Endpoint struct {
	Method         string   `json:"method"`
	Path           string   `json:"path"`
	Params         []Field  `json:"params,omitempty"`
	RequestFields  []Field  `json:"request_fields,omitempty"`
	ResponseFields []Field  `json:"response_fields,omitempty"`
	Headers        []Field  `json:"headers,omitempty"`
	HandlerClass   string   `json:"handler_class,omitempty"`
	HandlerMethod  string   `json:"handler_method,omitempty"`
	Imports        []string `json:"imports,omitempty"`
	SourceFile     string   `json:"source_file,omitempty"`
	SourceLine     int      `json:"source_line,omitempty"`
}

// ConstDecl — константа из кода (вход для L3, этап 1).
type ConstDecl struct {
	Symbol     string `json:"symbol"`
	FilePath   string `json:"file_path"`
	Expression string `json:"expression"`
}

// SampleValue — одно значение из runtime-сэмпла с адресом внутри тела.
type SampleValue struct {
	JSONPath string `json:"json_path"` // $.customer.email
	Value    string `json:"value"`
}

// Sample — сэмпл request/response (вход для L3, этап 2).
// Сбор сэмплов — ответственность внешней системы; движок только принимает их.
type Sample struct {
	Method    string        `json:"method"`
	Path      string        `json:"path"`
	Direction string        `json:"direction"` // request | response
	Values    []SampleValue `json:"values"`
}

// Inventory — вход движка.
type Inventory struct {
	Endpoints  []Endpoint  `json:"endpoints"`
	ConstDecls []ConstDecl `json:"const_decls,omitempty"`
	Samples    []Sample    `json:"samples,omitempty"`
}

// MatchedRule — сработавшее правило с типом совпадения.
// Текст паттерна в находку не попадает — только идентификатор правила.
type MatchedRule struct {
	RuleID    string `json:"rule_id"`
	MatchType string `json:"match_type"` // exact_name | normalized_name | path | class_name | import | value | type
}

// RiskAttributes — признаки endpoint для внешнего расчёта риска.
type RiskAttributes struct {
	Direction       string `json:"direction,omitempty"` // request | response
	IsAdminPath     bool   `json:"is_admin_path"`
	IsBulkOperation bool   `json:"is_bulk_operation"`
	HTTPMethod      string `json:"http_method"`
}

// FindingEndpoint — ссылка на endpoint внутри находки.
type FindingEndpoint struct {
	Method     string `json:"method"`
	Path       string `json:"path"`
	Handler    string `json:"handler,omitempty"`
	SourceFile string `json:"source_file,omitempty"`
	SourceLine int    `json:"source_line,omitempty"`
}

// FindingField — ссылка на поле; nil для endpoint-level находок.
type FindingField struct {
	Name     string `json:"name"`
	Location string `json:"location"` // param | request_body | response_body | header
	JSONPath string `json:"json_path,omitempty"`
	Type     string `json:"type,omitempty"`
}

// Finding — выходной контракт (SDD-ENG-5).
// Никогда не содержит текст regex-паттерна и сырые значения данных.
type Finding struct {
	FindingID       string          `json:"finding_id"` // стабильный hash(method+path+jsonPath+category)
	Endpoint        FindingEndpoint `json:"endpoint"`
	Field           *FindingField   `json:"field"` // null => endpoint-level
	Category        string          `json:"category"`
	MatchedRules    []MatchedRule   `json:"matched_rules"`
	ContextSignals  []string        `json:"context_signals,omitempty"` // id сработавших L2-правил
	RiskAttributes  RiskAttributes  `json:"risk_attributes"`
	RulesVersion    string          `json:"rules_version"`
	Recommendations []string        `json:"recommendations,omitempty"` // например "runtime_scan_required"
}

// ValueFinding — находка L3 по значению (константа / сэмпл).
// Сырое значение не сохраняется — только маскированный фрагмент.
type ValueFinding struct {
	FindingID    string        `json:"finding_id"`
	Source       string        `json:"source"` // const:<file>:<symbol> | sample:<method> <path>:<jsonPath>
	Category     string        `json:"category"`
	MatchedRules []MatchedRule `json:"matched_rules"`
	MaskedValue  string        `json:"masked_value"` // iv***@ex***.com
	RulesVersion string        `json:"rules_version"`
}

// Summary — счётчики по результату скана.
type Summary struct {
	Endpoints      int            `json:"endpoints"`
	Findings       int            `json:"findings"`
	ValueFindings  int            `json:"value_findings"`
	ByCategory     map[string]int `json:"by_category"`
	DurationMillis int64          `json:"duration_ms"`
}

// Report — полный результат скана.
type Report struct {
	EngineVersion string         `json:"engine_version"`
	RulesVersion  string         `json:"rules_version"`
	Summary       Summary        `json:"summary"`
	Findings      []Finding      `json:"findings"`
	ValueFindings []ValueFinding `json:"value_findings,omitempty"`
	Diagnostics   []string       `json:"diagnostics,omitempty"` // например: правило с нереализованным post_check пропущено
}
