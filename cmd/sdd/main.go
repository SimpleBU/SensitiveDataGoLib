// sdd — консольная утилита детекции чувствительных данных в API.
// Тонкий потребитель библиотеки: вся логика — в публичных пакетах
// engine / model / rules / parser.
//
// Использование:
//
//	sdd scan  -input inventory.json -rules ./rules [-format json|summary] [-out report.json]
//	sdd rules -rules ./rules            # валидация набора правил
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"sort"

	"github.com/SimpleBU/SensitiveDataGoLib/engine"
	"github.com/SimpleBU/SensitiveDataGoLib/model"
	"github.com/SimpleBU/SensitiveDataGoLib/parser"
	"github.com/SimpleBU/SensitiveDataGoLib/rules"
)

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}
	switch os.Args[1] {
	case "scan":
		cmdScan(os.Args[2:])
	case "rules":
		cmdRules(os.Args[2:])
	default:
		usage()
		os.Exit(2)
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, `sdd — детекция чувствительных данных в API

Команды:
  scan  -input <inventory.json> -rules <dir> [-format json|summary] [-out <file>]
  rules -rules <dir>`)
}

func cmdRules(args []string) {
	fs := flag.NewFlagSet("rules", flag.ExitOnError)
	dir := fs.String("rules", "./rules", "каталог с yaml-правилами")
	_ = fs.Parse(args)

	set, err := rules.NewFileLoader(*dir).Load()
	if err != nil {
		fatal(err)
	}
	fmt.Printf("Правил загружено: %d (версия набора %s)\n", len(set.Rules), set.Version)
	for _, s := range set.Skipped {
		fmt.Printf("  ПРОПУЩЕНО: %s\n", s)
	}
	if len(set.Skipped) > 0 {
		os.Exit(1)
	}
}

func cmdScan(args []string) {
	fs := flag.NewFlagSet("scan", flag.ExitOnError)
	input := fs.String("input", "", "файл инвентаризации (route_candidates JSON)")
	dir := fs.String("rules", "./rules", "каталог с yaml-правилами")
	format := fs.String("format", "summary", "json | summary")
	out := fs.String("out", "", "файл для полного JSON-отчёта")
	_ = fs.Parse(args)

	if *input == "" {
		fatal(fmt.Errorf("не указан -input"))
	}
	set, err := rules.NewFileLoader(*dir).Load()
	if err != nil {
		fatal(err)
	}
	inv, err := parser.LoadRouteCandidates(*input)
	if err != nil {
		fatal(err)
	}

	rep := engine.Scan(inv, set)

	if *out != "" {
		data, _ := json.MarshalIndent(rep, "", "  ")
		if err := os.WriteFile(*out, data, 0o644); err != nil {
			fatal(err)
		}
	}

	if *format == "json" {
		data, _ := json.MarshalIndent(rep, "", "  ")
		fmt.Println(string(data))
		return
	}
	printSummary(rep)
}

func printSummary(rep *model.Report) {
	s := rep.Summary
	fmt.Printf("Движок %s | правила %s\n", rep.EngineVersion, rep.RulesVersion)
	fmt.Printf("Endpoints: %d | Находок по полям/endpoint: %d | По значениям: %d | %d мс\n\n",
		s.Endpoints, s.Findings, s.ValueFindings, s.DurationMillis)

	fmt.Println("По категориям:")
	cats := make([]string, 0, len(s.ByCategory))
	for c := range s.ByCategory {
		cats = append(cats, c)
	}
	sort.Strings(cats)
	for _, c := range cats {
		fmt.Printf("  %-13s %d\n", c, s.ByCategory[c])
	}

	fmt.Println("\nНаходки:")
	for _, f := range rep.Findings {
		field := "<endpoint>"
		if f.Field != nil {
			field = f.Field.Name
		}
		fmt.Printf("  [%s] %-6s %-60s %s\n", f.Category, f.Endpoint.Method, f.Endpoint.Path, field)
	}
	if len(rep.ValueFindings) > 0 {
		fmt.Println("\nНаходки по значениям:")
		for _, f := range rep.ValueFindings {
			fmt.Printf("  [%s] %s = %s\n", f.Category, f.Source, f.MaskedValue)
		}
	}
	for _, d := range rep.Diagnostics {
		fmt.Printf("\nДиагностика: %s\n", d)
	}
}

func fatal(err error) {
	fmt.Fprintln(os.Stderr, "ошибка:", err)
	os.Exit(1)
}
