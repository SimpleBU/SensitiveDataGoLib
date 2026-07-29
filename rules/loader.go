package rules

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"sort"

	"gopkg.in/yaml.v3"
)

// Loader — точка расширения источника правил.
// Реализация по умолчанию — FileLoader (директория с yaml);
// БД, git и прочие источники реализуются снаружи библиотеки.
type Loader interface {
	Load() (*Set, error)
}

// FileLoader загружает правила из каталога с *.yaml / *.yml файлами.
type FileLoader struct {
	Dir string
}

func NewFileLoader(dir string) *FileLoader { return &FileLoader{Dir: dir} }

func (l *FileLoader) Load() (*Set, error) { return LoadDir(l.Dir) }

// LoadDir загружает все *.yaml / *.yml из каталога.
// Ошибка компиляции одного правила не роняет набор: правило попадает
// в Skipped с указанием файла, id и причины. Ошибкой загрузки считается
// только нечитаемый файл, некорректный YAML или пустой каталог.
func LoadDir(dir string) (*Set, error) {
	files, err := filepath.Glob(filepath.Join(dir, "*.yaml"))
	if err != nil {
		return nil, err
	}
	yml, _ := filepath.Glob(filepath.Join(dir, "*.yml"))
	files = append(files, yml...)
	sort.Strings(files)
	if len(files) == 0 {
		return nil, fmt.Errorf("в каталоге %s нет yaml-файлов правил", dir)
	}

	set := &Set{}
	h := sha256.New()
	for _, f := range files {
		data, err := os.ReadFile(f)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", f, err)
		}
		h.Write(data)

		var rs []*Rule
		if err := yaml.Unmarshal(data, &rs); err != nil {
			return nil, fmt.Errorf("%s: некорректный YAML: %w", f, err)
		}
		for _, r := range rs {
			if err := r.Compile(); err != nil {
				id := r.ID
				if id == "" {
					id = "<без id>"
				}
				set.Skipped = append(set.Skipped, fmt.Sprintf("%s [%s]: %v", filepath.Base(f), id, err))
				continue
			}
			set.Rules = append(set.Rules, r)
		}
	}
	set.Version = hex.EncodeToString(h.Sum(nil))[:12]
	return set, nil
}
