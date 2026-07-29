package engine_test

// Минимальный сценарий использования библиотеки:
// rules.Load → engine.Scan → перебор находок.
// Правила подаются снаружи (здесь — синтетический тестовый набор);
// продакшен-набор подключается так же, указанием своего каталога.

import (
	"fmt"

	"github.com/SimpleBU/SensitiveDataGoLib/engine"
	"github.com/SimpleBU/SensitiveDataGoLib/model"
	"github.com/SimpleBU/SensitiveDataGoLib/rules"
)

func Example() {
	set, err := rules.NewFileLoader("../testdata/fixtures/rules-minimal").Load()
	if err != nil {
		fmt.Println("ошибка загрузки правил:", err)
		return
	}

	inv := &model.Inventory{
		Endpoints: []model.Endpoint{{
			Method: "GET",
			Path:   "/v1/users/{id}",
			ResponseFields: []model.Field{
				{Name: "email", In: "body", JSONPath: "$.email"},
				{Name: "status", In: "body", JSONPath: "$.status"},
			},
		}},
	}

	rep := engine.Scan(inv, set)
	for _, f := range rep.Findings {
		field := "<endpoint>"
		if f.Field != nil {
			field = f.Field.Name
		}
		fmt.Printf("[%s] %s %s %s (правила: %s)\n",
			f.Category, f.Endpoint.Method, f.Endpoint.Path, field, f.MatchedRules[0].RuleID)
	}
	// Output:
	// [PII_DIRECT] GET /v1/users/{id} <endpoint> (правила: t2.path.users)
	// [PII_DIRECT] GET /v1/users/{id} email (правила: t1.email)
}
