package admin

import (
	"fmt"
	"slices"
	"strings"
	"time"

	"ldapdesk/internal/config"
	"ldapdesk/internal/desk"
	"ldapdesk/internal/lang"
	"ldapdesk/internal/loginlog"
	"ldapdesk/internal/words"
)

// chartSpan 是圖上有多久。
const chartSpan = 2 * time.Hour

// chart 是過去兩小時的登入圖，一個服務一列。位置都是百分比，所以多寬的畫面都對得上。
type chart struct {
	Rows   []*chartRow
	Locked []block // 鎖著的時間，每一列後面都要畫
	Ticks  []tick
	Text   string // 整張圖的意思，給看不到圖的人
}

type chartRow struct {
	Name       string
	Often      string // 「每 6 分鐘」，不是規律重試就空的
	Fails, OKs []*mark
	failed     []time.Time
}

// mark 是一分鐘裡的登入。同一分鐘的畫成一個，不然有人狂試的時候要畫幾千個。
type mark struct {
	X, Tip string
	at     time.Time
	count  int
}

type block struct{ X, Width, Tip string }

type tick struct {
	X, Text string
	Anchor  string // start、middle、end。靠邊的字才不會超出去
	Half    bool   // 半點，或離「現在」太近。手機上排不下
}

// newChart 的 v 是系統管理員看到的，有成功的。這兩小時沒有登入就回傳 nil。
func newChart(cfg *config.Config, v *desk.View, now time.Time) *chart {
	from := now.Add(-chartSpan)
	place := func(t time.Time) float64 { return 100 * float64(t.Sub(from)) / float64(chartSpan) }
	percent := func(f float64) string { return fmt.Sprintf("%.2f%%", f) }
	clock := func(t time.Time) string { return words.Clock(cfg, t, t) } // 只有兩小時，不用寫日期

	rows := map[string]*chartRow{}
	var keys []string
	for _, l := range slices.Backward(v.Logins) { // 從舊的開始
		good := l.What == loginlog.OK || l.What == loginlog.MustChange
		if l.At.Before(from) || l.At.After(now) || !good && !l.Bad { // 改密碼、解鎖不是登入
			continue
		}
		key := l.App
		if key == "" { // 不知道是哪個服務的，用來源的名字分
			key = "?" + l.Where
		}
		row := rows[key]
		if row == nil {
			row = &chartRow{Name: where(cfg.Lang, l)}
			rows[key], keys = row, append(keys, key)
		}
		if good {
			row.OKs = addMark(row.OKs, l.At, percent(place(l.At)))
			continue
		}
		row.Fails = addMark(row.Fails, l.At, percent(place(l.At)))
		if l.What.Failed() {
			row.failed = append(row.failed, l.At)
		}
	}
	if len(rows) == 0 {
		return nil
	}

	c := &chart{}
	var text []string
	cfg.SortServices(keys)
	for _, key := range keys {
		row := rows[key]
		if p, ok := loginlog.FindRetry(row.failed, now); ok && p.Every > 0 {
			row.Often = words.Every(cfg.Lang, p.Every)
		}
		var parts []string
		for _, x := range []struct {
			one, many, all lang.Text // 一次、同一分鐘好幾次、總共
			often          string
			marks          []*mark
		}{
			{lang.Text{ZH: "%s失敗", EN: "%s, failed"}, lang.Text{ZH: "%s失敗 %d 次", EN: "%s, %d failed"}, lang.Text{ZH: "失敗 %d 次", EN: "%d failed"}, row.Often, row.Fails},
			{lang.Text{ZH: "%s成功", EN: "%s, succeeded"}, lang.Text{ZH: "%s成功 %d 次", EN: "%s, %d succeeded"}, lang.Text{ZH: "成功 %d 次", EN: "%d succeeded"}, "", row.OKs},
		} {
			total := 0
			for _, m := range x.marks {
				total += m.count
				if m.Tip = cfg.T(x.one.ZH, x.one.EN, clock(m.at)); m.count > 1 {
					m.Tip = cfg.T(x.many.ZH, x.many.EN, clock(m.at), m.count)
				}
			}
			if total == 0 {
				continue
			}
			part := cfg.T(x.all.ZH, x.all.EN, total)
			if x.often != "" {
				part = cfg.T("%s，%s", "%s, %s", part, x.often)
			}
			parts = append(parts, cfg.T("%s，最後一次%s", "%s, last at %s", part, clock(x.marks[len(x.marks)-1].at)))
		}
		c.Rows = append(c.Rows, row)
		text = append(text, cfg.T("%s：%s", "%s: %s", row.Name, strings.Join(parts, cfg.T("；", "; "))))
	}

	var locked []string
	for _, s := range v.Locked {
		if !s.To.After(from) || s.From.After(now) {
			continue
		}
		when := cfg.T("%s到%s", "%s to %s", clock(s.From), clock(s.To))
		locked = append(locked, when)
		start, end := max(place(s.From), 0), min(place(s.To), 100)
		c.Locked = append(c.Locked, block{X: percent(start), Width: percent(end - start), Tip: cfg.T("已鎖定%s", "Locked %s", when)})
	}
	if len(locked) > 0 {
		text = append(text, cfg.T("帳號鎖定時間：%s", "Account locked: %s", cfg.Lang.Join(locked)))
	}
	c.Text = strings.Join(text, cfg.T("。", ". "))

	at := from.In(cfg.Location())
	for t := time.Date(at.Year(), at.Month(), at.Day(), at.Hour(), 0, 0, 0, at.Location()); !t.After(now); t = t.Add(30 * time.Minute) {
		if t.Before(from) {
			continue
		}
		p := place(t)
		if p > 90 { // 會和「現在」疊在一起
			break
		}
		x := tick{X: percent(p), Text: clock(t), Anchor: "middle", Half: t.Minute() != 0 || p > 72}
		if p < 8 {
			x.Anchor = "start"
		}
		c.Ticks = append(c.Ticks, x)
	}
	c.Ticks = append(c.Ticks, tick{X: "100%", Text: cfg.T("現在", "Now"), Anchor: "end"})
	return c
}

func addMark(marks []*mark, at time.Time, x string) []*mark {
	if n := len(marks); n > 0 && marks[n-1].at.Truncate(time.Minute).Equal(at.Truncate(time.Minute)) {
		marks[n-1].count++
		return marks
	}
	return append(marks, &mark{X: x, at: at, count: 1})
}
