package rules

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const fixturesDir = "../testdata/fixtures/rules-minimal"

func TestLoadDirFixtures(t *testing.T) {
	set, err := LoadDir(fixturesDir)
	if err != nil {
		t.Fatalf("LoadDir: %v", err)
	}
	if len(set.Rules) == 0 {
		t.Fatal("правила не загрузились")
	}
	if set.Version == "" || len(set.Version) != 12 {
		t.Fatalf("некорректная версия набора: %q", set.Version)
	}
}

func TestVersionDeterministic(t *testing.T) {
	a, err := LoadDir(fixturesDir)
	if err != nil {
		t.Fatal(err)
	}
	b, err := LoadDir(fixturesDir)
	if err != nil {
		t.Fatal(err)
	}
	if a.Version != b.Version {
		t.Fatalf("версия недетерминирована: %s != %s", a.Version, b.Version)
	}
}

func TestBrokenRulesGoToSkipped(t *testing.T) {
	set, err := LoadDir(fixturesDir)
	if err != nil {
		t.Fatalf("ошибка одного правила не должна ронять загрузку: %v", err)
	}

	wantSkipped := map[string]bool{
		"t9.bad_syntax": false, // битый синтаксис
		"t9.redos":      false, // опасный паттерн (a+)+$
		"<без id>":      false, // правило без id
		"t9.no_pattern": false, // правило без pattern
	}
	for _, s := range set.Skipped {
		if !strings.Contains(s, "broken.yaml") {
			t.Errorf("в Skipped нет имени файла: %q", s)
		}
		for id := range wantSkipped {
			if strings.Contains(s, "["+id+"]") {
				wantSkipped[id] = true
			}
		}
	}
	for id, found := range wantSkipped {
		if !found {
			t.Errorf("правило %s должно быть в Skipped; Skipped=%v", id, set.Skipped)
		}
	}

	// Валидное правило из того же файла загрузилось.
	found := false
	for _, r := range set.Rules {
		if r.ID == "t9.ok" {
			found = true
		}
		if r.ID == "t9.redos" || r.ID == "t9.bad_syntax" {
			t.Errorf("битое правило %s не должно попасть в набор", r.ID)
		}
	}
	if !found {
		t.Error("валидное правило t9.ok из broken.yaml должно загрузиться")
	}
}

func TestReDoSGuard(t *testing.T) {
	dangerous := []string{`(a+)+$`, `([a-z]*)*x`, `(\d+)*$`, `((ab)+)+`}
	for _, p := range dangerous {
		r := &Rule{ID: "t", Pattern: p}
		if err := r.Compile(); err == nil {
			t.Errorf("опасный паттерн %q должен отклоняться", p)
		}
	}
	safe := []string{
		`(?i)^(email|user_email)$`,
		`[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}`,
		`\b\d{10}(\d{2})?\b`,
		`\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b`,
		`\+?[1-9]\d{0,2}[\s\-.]?\(?\d{2,4}\)?[\s\-.]?\d{2,4}([\s\-.]?\d{2,4})?`,
	}
	for _, p := range safe {
		r := &Rule{ID: "t", Pattern: p}
		if err := r.Compile(); err != nil {
			t.Errorf("безопасный паттерн %q не должен отклоняться: %v", p, err)
		}
	}
}

func TestCyrillicPattern(t *testing.T) {
	set, err := LoadDir(fixturesDir)
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range set.Rules {
		if r.ID == "t1.cyrillic" {
			if !r.Re.MatchString("фио") || !r.Re.MatchString("ФИО") {
				t.Error("кириллический паттерн должен матчить фио/ФИО")
			}
			return
		}
	}
	t.Fatal("правило t1.cyrillic не найдено")
}

func TestByTargetRespectsEnabled(t *testing.T) {
	set, err := LoadDir(fixturesDir)
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range set.ByTarget("param_name") {
		if r.ID == "t1.disabled" {
			t.Error("выключенное правило не должно возвращаться ByTarget")
		}
	}
}

func TestLoadDirEmpty(t *testing.T) {
	if _, err := LoadDir(t.TempDir()); err == nil {
		t.Error("пустой каталог должен давать ошибку")
	}
}

func TestLiveSetReloadKeepsOldOnError(t *testing.T) {
	dir := t.TempDir()
	rule := "- id: live.a\n  category: METADATA\n  target: [param_name]\n  pattern: '^a$'\n"
	path := filepath.Join(dir, "r.yaml")
	if err := os.WriteFile(path, []byte(rule), 0o644); err != nil {
		t.Fatal(err)
	}

	ls, err := NewLiveSet(NewFileLoader(dir))
	if err != nil {
		t.Fatal(err)
	}
	old := ls.Current()
	if len(old.Rules) != 1 {
		t.Fatalf("ожидалось 1 правило, есть %d", len(old.Rules))
	}

	// Ломаем источник (нечитаемый YAML — ошибка загрузки всего набора).
	if err := os.WriteFile(path, []byte("{{{ not yaml"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := ls.Reload(); err == nil {
		t.Fatal("Reload на битом источнике должен вернуть ошибку")
	}
	if ls.Current() != old {
		t.Error("при ошибке Reload старый набор должен остаться активным")
	}

	// Чиним — Reload подхватывает новый набор.
	rule2 := rule + "- id: live.b\n  category: METADATA\n  target: [param_name]\n  pattern: '^b$'\n"
	if err := os.WriteFile(path, []byte(rule2), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := ls.Reload(); err != nil {
		t.Fatalf("Reload: %v", err)
	}
	if len(ls.Current().Rules) != 2 {
		t.Errorf("после Reload ожидалось 2 правила, есть %d", len(ls.Current().Rules))
	}
	if ls.Current().Version == old.Version {
		t.Error("версия набора должна измениться после правки файла")
	}
}
