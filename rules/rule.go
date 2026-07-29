// Package rules — загрузка и хранение набора правил детекции (SDD-ENG-2).
//
// Regex компилируются стандартным пакетом regexp (RE2-семантика, линейное
// время выполнения). Дополнительно guard отклоняет паттерны с вложенными
// неограниченными повторами вида (a+)+ — они безопасны в RE2, но объявлены
// опасными критериями приёмки и почти всегда означают ошибку автора правила.
package rules

import (
	"fmt"
	"regexp"
	"regexp/syntax"
)

// Rule — одно правило из YAML.
type Rule struct {
	ID            string   `yaml:"id"`
	Category      string   `yaml:"category"` // пусто для attribute-only правил
	Target        []string `yaml:"target"`   // param_name | body_field | response_field | header | path | class_name | import | value
	Pattern       string   `yaml:"pattern"`
	PostCheck     string   `yaml:"post_check"`
	SetsAttribute string   `yaml:"sets_attribute"` // is_admin_path | is_bulk_operation
	Enabled       *bool    `yaml:"enabled"`
	Description   string   `yaml:"description"`
	Examples      struct {
		Match   []string `yaml:"match"`
		NoMatch []string `yaml:"no_match"`
	} `yaml:"examples"`

	Re *regexp.Regexp `yaml:"-"`
}

func (r *Rule) IsEnabled() bool { return r.Enabled == nil || *r.Enabled }

func (r *Rule) HasTarget(t string) bool {
	for _, x := range r.Target {
		if x == t {
			return true
		}
	}
	return false
}

// Compile проверяет паттерн guard-ом и компилирует его.
func (r *Rule) Compile() error {
	if r.ID == "" {
		return fmt.Errorf("правило без id")
	}
	if r.Pattern == "" {
		return fmt.Errorf("правило без pattern")
	}
	if err := checkPatternSafety(r.Pattern); err != nil {
		return err
	}
	re, err := regexp.Compile(r.Pattern)
	if err != nil {
		return fmt.Errorf("не компилируется: %w", err)
	}
	r.Re = re
	return nil
}

// checkPatternSafety отклоняет вложенные неограниченные повторы: (a+)+, ([a-z]*)* и т.п.
func checkPatternSafety(pattern string) error {
	parsed, err := syntax.Parse(pattern, syntax.Perl)
	if err != nil {
		return fmt.Errorf("не компилируется: %w", err)
	}
	if bad := findNestedUnbounded(parsed); bad != nil {
		return fmt.Errorf("опасный паттерн: вложенный неограниченный повтор %q", bad.String())
	}
	return nil
}

func isUnbounded(r *syntax.Regexp) bool {
	switch r.Op {
	case syntax.OpStar, syntax.OpPlus:
		return true
	case syntax.OpRepeat:
		return r.Max < 0
	}
	return false
}

func containsUnbounded(r *syntax.Regexp) bool {
	if isUnbounded(r) {
		return true
	}
	for _, s := range r.Sub {
		if containsUnbounded(s) {
			return true
		}
	}
	return false
}

func findNestedUnbounded(r *syntax.Regexp) *syntax.Regexp {
	if isUnbounded(r) {
		for _, s := range r.Sub {
			if containsUnbounded(s) {
				return r
			}
		}
	}
	for _, s := range r.Sub {
		if bad := findNestedUnbounded(s); bad != nil {
			return bad
		}
	}
	return nil
}

// Set — иммутабельный скомпилированный набор правил.
type Set struct {
	Rules   []*Rule
	Version string   // детерминированный hash содержимого всех файлов правил
	Skipped []string // диагностика: какие правила не прошли компиляцию и почему
}

// ByTarget возвращает включённые правила с данным target.
func (s *Set) ByTarget(t string) []*Rule {
	var out []*Rule
	for _, r := range s.Rules {
		if r.IsEnabled() && r.HasTarget(t) {
			out = append(out, r)
		}
	}
	return out
}
