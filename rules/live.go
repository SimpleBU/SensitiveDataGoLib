package rules

import "sync/atomic"

// LiveSet — потокобезопасная горячая перезагрузка набора правил
// для долгоживущих процессов. Current можно звать из любых горутин;
// при ошибке Reload старый набор остаётся активным.
type LiveSet struct {
	loader Loader
	cur    atomic.Pointer[Set]
}

// NewLiveSet выполняет первичную загрузку; при её ошибке LiveSet не создаётся.
func NewLiveSet(l Loader) (*LiveSet, error) {
	set, err := l.Load()
	if err != nil {
		return nil, err
	}
	ls := &LiveSet{loader: l}
	ls.cur.Store(set)
	return ls, nil
}

// Reload атомарно подменяет набор. При ошибке загрузки набор не меняется.
func (ls *LiveSet) Reload() error {
	set, err := ls.loader.Load()
	if err != nil {
		return err
	}
	ls.cur.Store(set)
	return nil
}

// Current возвращает активный набор правил.
func (ls *LiveSet) Current() *Set { return ls.cur.Load() }
