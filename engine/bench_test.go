package engine

// Бенчмарк производительности (SDD-ENG-6): 1000 endpoints / 50 000 полей,
// инвентаризация генерируется на лету и не хранится файлом.

import (
	"fmt"
	"testing"
	"time"

	"github.com/SimpleBU/SensitiveDataGoLib/model"
	"github.com/SimpleBU/SensitiveDataGoLib/rules"
)

// syntheticInventory: 1000 endpoints × 50 полей = 50 000 полей.
func syntheticInventory() *model.Inventory {
	fieldNames := []string{
		"email", "login", "status", "priority", "version", "candidateUserId",
		"payload", "createdAt", "updatedAt", "description",
	}
	inv := &model.Inventory{}
	for i := 0; i < 1000; i++ {
		ep := model.Endpoint{
			Method:       "GET",
			Path:         fmt.Sprintf("/v1/service%d/items/{id}", i),
			HandlerClass: fmt.Sprintf("Service%dController", i),
		}
		for j := 0; j < 50; j++ {
			name := fieldNames[j%len(fieldNames)]
			ep.ResponseFields = append(ep.ResponseFields, model.Field{
				Name:        name,
				JSONPath:    fmt.Sprintf("$.data[%d].%s", j, name),
				IsContainer: name == "payload",
			})
		}
		inv.Endpoints = append(inv.Endpoints, ep)
	}
	return inv
}

func BenchmarkScan1000Endpoints50kFields(b *testing.B) {
	set, err := rules.LoadDir(fixturesDir)
	if err != nil {
		b.Fatal(err)
	}
	inv := syntheticInventory()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		Scan(inv, set)
	}
}

// Критерий приёмки: скан 1000 endpoints / 50 000 полей ≤ 60 секунд.
func TestScanLargeInventoryUnder60s(t *testing.T) {
	set, err := rules.LoadDir(fixturesDir)
	if err != nil {
		t.Fatal(err)
	}
	inv := syntheticInventory()

	start := time.Now()
	rep := Scan(inv, set)
	elapsed := time.Since(start)

	if elapsed > 60*time.Second {
		t.Errorf("скан занял %v — превышен лимит 60 секунд", elapsed)
	}
	if rep.Summary.Endpoints != 1000 {
		t.Errorf("endpoints = %d, want 1000", rep.Summary.Endpoints)
	}
	t.Logf("скан 1000 endpoints / 50 000 полей: %v, находок %d", elapsed, rep.Summary.Findings)
}
