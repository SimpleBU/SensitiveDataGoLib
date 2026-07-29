package engine

// Golden-тест на реальном наборе правил и реальной инвентаризации.
// Продакшен-правила и инвентаризация в репозиторий не попадают — пути к ним
// подаются через переменные окружения; без них тест пропускается, и
// go test ./... работает у любого контрибьютора.
//
//	SDD_ACCEPTANCE_RULES_DIR  — каталог с продакшен-yaml (обязательно)
//	SDD_ACCEPTANCE_INVENTORY  — файл route_candidates JSON (обязательно)
//	SDD_ACCEPTANCE_GOLDEN     — файл-эталон списка finding_id (опционально):
//	                            нет файла — создаётся (фиксация эталона),
//	                            есть — результат сравнивается с ним

import (
	"os"
	"strings"
	"testing"

	"github.com/SimpleBU/SensitiveDataGoLib/model"
	"github.com/SimpleBU/SensitiveDataGoLib/parser"
	"github.com/SimpleBU/SensitiveDataGoLib/rules"
)

func TestAcceptanceGolden(t *testing.T) {
	rulesDir := os.Getenv("SDD_ACCEPTANCE_RULES_DIR")
	invPath := os.Getenv("SDD_ACCEPTANCE_INVENTORY")
	if rulesDir == "" || invPath == "" {
		t.Skip("пропущено: задайте SDD_ACCEPTANCE_RULES_DIR и SDD_ACCEPTANCE_INVENTORY " +
			"(пути к продакшен-правилам и референсной инвентаризации) для полного прогона")
	}

	set, err := rules.LoadDir(rulesDir)
	if err != nil {
		t.Fatalf("загрузка продакшен-правил: %v", err)
	}
	if len(set.Skipped) > 0 {
		t.Errorf("продакшен-набор загрузился с пропусками: %v", set.Skipped)
	}
	inv, err := parser.LoadRouteCandidates(invPath)
	if err != nil {
		t.Fatalf("загрузка инвентаризации: %v", err)
	}

	rep := Scan(inv, set)
	if rep.Summary.Findings == 0 {
		t.Error("на референсной инвентаризации не найдено ни одной находки")
	}

	// Воспроизводимость на реальном объёме.
	rep2 := Scan(inv, set)
	if idList(rep.Findings, rep.ValueFindings) != idList(rep2.Findings, rep2.ValueFindings) {
		t.Error("повторный скан дал другой список finding_id")
	}

	golden := os.Getenv("SDD_ACCEPTANCE_GOLDEN")
	if golden == "" {
		t.Logf("эталон не задан (SDD_ACCEPTANCE_GOLDEN); находок: %d, по значениям: %d, версия правил %s",
			rep.Summary.Findings, rep.Summary.ValueFindings, rep.RulesVersion)
		return
	}
	got := idList(rep.Findings, rep.ValueFindings)
	want, err := os.ReadFile(golden)
	if os.IsNotExist(err) {
		if err := os.WriteFile(golden, []byte(got), 0o644); err != nil {
			t.Fatalf("не удалось зафиксировать эталон: %v", err)
		}
		t.Logf("эталон зафиксирован: %s (%d строк)", golden, strings.Count(got, "\n"))
		return
	}
	if err != nil {
		t.Fatal(err)
	}
	if got != string(want) {
		t.Errorf("результат разошёлся с эталоном %s: удалите файл для перефиксации, "+
			"если изменение находок ожидаемо", golden)
	}
}

func idList(ff []model.Finding, vf []model.ValueFinding) string {
	var sb strings.Builder
	for _, f := range ff {
		sb.WriteString(f.FindingID + "\n")
	}
	for _, f := range vf {
		sb.WriteString(f.FindingID + "\n")
	}
	return sb.String()
}
