package tui

import (
	"slices"

	tea "charm.land/bubbletea/v2"

	"ldapdesk/internal/lang"
	"ldapdesk/internal/words"
)

const atOnce = 500 // 紀錄一次讀幾筆

// feed 是一直會有新的加在最上面的清單：登入紀錄和操作紀錄。
type feed[T comparable] struct {
	list   []T
	pick   pick
	newer  int  // 往下看的時候，上面又多了幾筆
	older  bool // 正在等更早的
	loaded bool
	err    error
}

// receive 換成新的一份。正在看第一筆的話就一直看最新的；往下看到某一筆的話，新的加在上面也還是停在那一筆。
func (f *feed[T]) receive(list []T, err error) {
	f.loaded, f.err = true, err
	if err != nil {
		f.older = false
		return
	}
	if at := f.pick.at; at > 0 && at < len(f.list) {
		if i := slices.Index(list, f.list[at]); i >= 0 {
			f.newer += max(0, i-at)
			f.pick.first += i - at
			f.pick.at = i
		}
	}
	if f.list = list; f.older {
		f.older = false
		f.pick.at++
		f.pick.within(len(list))
	}
}

// clear 是條件換了。舊的那些不符合，不能留在畫面上。
func (f *feed[T]) clear() { *f = feed[T]{} }

// press 上下選。停在最後一筆又按 ↓ 的話，more 多讀一些更早的。
func (f *feed[T]) press(k tea.KeyPressMsg, limit int, more func() tea.Cmd) (tea.Cmd, bool) {
	last := len(f.list) > 0 && f.pick.at == len(f.list)-1
	if s := k.String(); last && len(f.list) >= limit && (s == "down" || s == "j" || s == "pgdown" || s == "space") {
		if f.older {
			return nil, true
		}
		f.older = true
		return more(), true
	}
	done := f.pick.press(k, len(f.list))
	if f.pick.at == 0 {
		f.newer = 0
	}
	return nil, done
}

// rows 畫清單，不一定用滿 h 行。
func (f *feed[T]) rows(m *model, w, h int, row func(x T) []Line) []string {
	switch {
	case !f.loaded:
		return []string{m.look.row(w, Line{Dim, m.loadingText()})}
	case len(f.list) == 0:
		return m.look.lines(w, text(Dim, "", m.t("沒有符合的紀錄", "No matching entries"), w))
	}
	var out []string
	if f.newer > 0 {
		out = append(out, m.look.row(w, Line{Key, m.t("↑ %d 筆新紀錄，按 Home 檢視", lang.N(f.newer, "↑ %d new entry, press Home to view", "↑ %d new entries, press Home to view"), f.newer)}))
	}
	return append(out, f.pick.rows(m, len(f.list), w, h-len(out), func(i int) []Line { return row(f.list[i]) })...)
}

func (m *model) loadingText() string { return m.t("讀取中…", "Loading…") }

// at 是選到的那一筆，沒有的話是 nil。
func (f *feed[T]) at() *T {
	if f.pick.at >= len(f.list) {
		return nil
	}
	return &f.list[f.pick.at]
}

// feedPage 是紀錄那一種畫面共同的排法：標題、上面的話、清單、選到的那一筆寫完整、最下面的說明。
func feedPage(m *model, title string, top, foot []Line, w, h int, rows func(h int) []string) []string {
	if long := m.t("%s，%s更新", "%s, updates %s", title, words.Every(m.cfg.Lang, loginsEvery)); Width(long) <= w { // 放不下就不寫多久更新一次
		title = long
	}
	return titled(m, title, w, h, func(h int) []string {
		foot := limit(foot, h/3)
		out := m.look.lines(w, limit(top, h/3))
		h -= len(out) + len(foot) + 1
		out = append(out, m.fill(rows(h), w, h+1)...)
		return append(out, m.look.lines(w, foot)...)
	})
}
