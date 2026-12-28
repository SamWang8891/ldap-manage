package tui

import (
	"fmt"
	"image/color"
	"maps"
	"math"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"

	tea "charm.land/bubbletea/v2"
	"charm.land/lipgloss/v2"
	"github.com/charmbracelet/colorprofile"

	"ldapdesk/internal/labtest"
)

// variables 讀 CSS 裡 :root 的顏色。
func variables(t *testing.T, file string) map[string]string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(labtest.Root(), "web", "static", file))
	if err != nil {
		t.Fatal(err)
	}
	_, css, _ := strings.Cut(string(b), ":root {")
	css, _, _ = strings.Cut(css, "}")
	out := map[string]string{}
	for _, m := range regexp.MustCompile(`--([\w-]+):\s*(#[0-9A-Fa-f]{6})`).FindAllStringSubmatch(css, -1) {
		out[m[1]] = strings.ToUpper(m[2])
	}
	return out
}

// 終端機和網頁是同一組顏色，網頁的改了這裡也要改。
func TestPaletteMatchesWeb(t *testing.T) {
	for file, p := range map[string]palette{"base.css": lightShades.all, "dark.css": darkShades.all} {
		css := variables(t, file)
		for name, got := range map[string]string{"page": p.page, "ink": p.ink, "ink-weak": p.weak, "main": p.main, "warn": p.warn, "line": p.line, "fill": p.fill, "fill-ink": p.fillInk} {
			if got != css[name] {
				t.Errorf("%s 的 --%s 是 %s，這裡是 %s", file, name, css[name], got)
			}
		}
	}
}

func contrast(a, b string) float64 {
	light := func(s string) float64 {
		r, g, b, _ := lipgloss.Color(s).RGBA()
		one := func(v uint32) float64 {
			if c := float64(v) / 0xffff; c > 0.04045 {
				return math.Pow((c+0.055)/1.055, 2.4)
			} else {
				return c / 12.92
			}
		}
		return 0.2126*one(r) + 0.7152*one(g) + 0.0722*one(b)
	}
	x, y := light(a), light(b)
	return (max(x, y) + 0.05) / (min(x, y) + 0.05)
}

// 每一種字在它的底色上都至少 4.5:1。
func TestContrast(t *testing.T) {
	for name, s := range map[string]shades{"亮色": lightShades, "暗色": darkShades, "不知道底色": eitherShades} {
		for colors, p := range map[string]palette{"全部顏色": s.all, "256 色": s.some, "16 色": s.few} {
			pages := []string{p.page}
			switch {
			case name == "不知道底色":
				pages = []string{"#000000", "#FFFFFF"}
			case colors == "全部顏色": // 自動的時候是終端機自己的底色，常見的是全黑或全白
				pages = append(pages, map[string]string{"亮色": "#FFFFFF", "暗色": "#000000"}[name])
			}
			for _, page := range pages {
				for _, ink := range []string{p.ink, p.weak, p.main, p.warn} {
					if ink != "" && contrast(ink, page) < 4.5 {
						t.Errorf("%s %s：%s 在 %s 上只有 %.2f:1", name, colors, ink, page, contrast(ink, page))
					}
				}
			}
			if p.fill != "" && contrast(p.fillInk, p.fill) < 4.5 {
				t.Errorf("%s %s：選到的那一列只有 %.2f:1", name, colors, contrast(p.fillInk, p.fill))
			}
		}
	}
	// 自己挑的 256 色要剛好是那 256 個裡面的，不然又會被換成別的
	for _, p := range []palette{lightShades.some, darkShades.some, eitherShades.some} {
		for _, c := range []string{p.page, p.ink, p.weak, p.main, p.warn, p.line, p.fill, p.fillInk} {
			if c == "" {
				continue
			}
			r, g, b, _ := colorprofile.ANSI256.Convert(lipgloss.Color(c)).RGBA()
			if got := lipgloss.Color(c); got != (color.RGBA{uint8(r >> 8), uint8(g >> 8), uint8(b >> 8), 0xff}) {
				t.Errorf("%s 不在 256 色裡", c)
			}
		}
	}
}

// paint 是畫面上用到的顏色：幾個地方換了字色、底色、反白。基本 16 色的編號記在 basic。
type paint struct {
	ink, back, reverse int
	basic              map[int]bool
}

var reStyle = regexp.MustCompile(`\x1b\[([0-9;]*)m`)

func paints(s string) paint {
	p := paint{basic: map[int]bool{}}
	for _, m := range reStyle.FindAllStringSubmatch(s, -1) {
		list := strings.Split(m[1], ";")
		for i := 0; i < len(list); i++ {
			switch n, _ := strconv.Atoi(list[i]); {
			case n == 38 || n == 48:
				if n == 38 {
					p.ink++
				} else {
					p.back++
				}
				i += map[string]int{"2": 4, "5": 2}[list[i+1]]
			case n == 7:
				p.reverse++
			case n >= 30 && n < 38 || n >= 90 && n < 98:
				p.ink++
				p.basic[n] = true
			case n >= 40 && n < 48 || n >= 100 && n < 108:
				p.back++
				p.basic[n] = true
			}
		}
	}
	return p
}

func TestThemes(t *testing.T) {
	l := newLab(t)
	uid := l.person("hq", "", "gitlab")
	l.lock("hq", uid)
	u := l.open("admin.wang").pick(uid)
	view := func() tea.View { return u.m.View() }
	has := func(c string) bool { // 有沒有用到這個字色
		r, g, b, _ := lipgloss.Color(c).RGBA()
		return strings.Contains(view().Content, fmt.Sprintf("38;2;%d;%d;%d", r>>8, g>>8, b>>8))
	}

	// 自動：只選字的顏色，不改底色
	if v := view(); v.BackgroundColor != nil || v.ForegroundColor != nil {
		t.Error("自動的時候不能換終端機的底色")
	}
	if !has(eitherShades.all.warn) {
		t.Error("還不知道底色的時候，要用兩邊都看得清楚的顏色")
	}
	u.send(tea.BackgroundColorMsg{Color: color.White})
	if !has(lightShades.all.warn) || has(eitherShades.all.warn) {
		t.Error("亮的底色沒有用亮色的字")
	}
	u.send(tea.BackgroundColorMsg{Color: color.Black})
	if !has(darkShades.all.warn) {
		t.Error("暗的底色沒有用暗色的字")
	}
	if n := paints(view().Content).back; n != 1 { // 只有選到的那一列
		t.Errorf("自動的時候有 %d 個地方畫了底色", n)
	}

	for _, x := range []struct {
		theme Theme
		p     palette
	}{{Light, lightShades.all}, {Dark, darkShades.all}} {
		if u.press("t"); u.m.theme != x.theme {
			t.Fatalf("按 t 變成 %s", u.m.theme)
		}
		v := view()
		if v.BackgroundColor != lipgloss.Color(x.p.page) || v.ForegroundColor != lipgloss.Color(x.p.ink) || !has(x.p.warn) {
			t.Errorf("%s：底色 %v 字色 %v", x.theme, v.BackgroundColor, v.ForegroundColor)
		}
		for i, line := range strings.Split(v.Content, "\n") { // 每一格都有底色，連空白也是
			for _, part := range strings.Split(line, "\x1b[m") {
				if part != "" && paints(part).back == 0 {
					t.Fatalf("%s：第 %d 行有一段沒有底色 %q", x.theme, i+1, part)
				}
			}
		}
		// 我們自己換了底色，這時候的回答不能當成終端機的底色
		if u.send(tea.BackgroundColorMsg{Color: lipgloss.Color(x.p.page)}); u.m.ground != dim {
			t.Errorf("%s：把我們自己的底色當成終端機的了", x.theme)
		}
	}
	u.press("t")
	if v := view(); u.m.theme != Auto || v.BackgroundColor != nil {
		t.Error("第三次要回到自動，並把底色還給終端機")
	}
	if len(u.timers) == 0 || u.timers[len(u.timers)-1] != (groundMsg{}) {
		t.Error("回到自動之後沒有再問一次底色")
	}
}

// 終端機的回答走得慢的話，後半段會變成打進來的字。所以表單和確認開著的時候不問，不然會混進他正在改的資料。
func TestNoQuestionInForm(t *testing.T) {
	l := newLab(t)
	uid := l.person("hq", "", "gitlab")
	u := l.open("admin.wang").pick(uid)
	u.pass(ldapEvery)
	last := u.m.asked
	for _, k := range []string{"e", "d"} {
		u.press(k)
		if u.pass(2 * ldapEvery); u.m.asked != last {
			t.Errorf("按了 %s 之後還在問底色", k)
		}
		u.press("esc")
	}
	if u.pass(ldapEvery); u.m.asked == last {
		t.Error("回到主畫面之後沒有再問")
	}
}

// NO_COLOR：完全不用顏色，也不換底色，靠字和符號就看得懂。
func TestNoColor(t *testing.T) {
	l := newLab(t)
	uid := l.person("hq", "", "gitlab")
	l.lock("hq", uid)
	for _, theme := range []Theme{Auto, Light, Dark} {
		u := l.startWith(Options{Config: l.cfg, Desk: l.login("admin.wang", ""), Store: l.store, Theme: theme}, true).pick(uid)
		for _, keys := range [][]string{{"esc"}, {"u"}, {"n", "s", "space"}, {"esc", "2", "a", "v"}, {"q", "r"}, {"q", "f"}, {"esc", "L"}, {"q", "t"}} {
			u.press(keys...)
			v := u.m.View()
			if p := paints(v.Content); p.ink+p.back+p.reverse > 0 || v.BackgroundColor != nil || v.ForegroundColor != nil {
				t.Fatalf("%s 按了 %v 之後有顏色：%q", theme, keys, v.Content)
			}
		}
		u.sees("NO_COLOR", "> 測試"+uid, "✗ 被鎖住了", "✓ 服務")
		if u.press("u").sees("y 解鎖"); u.m.theme != theme {
			t.Error("NO_COLOR 的時候 t 沒有用")
		}
	}
}

// 經過 ssh 通常只有 256 色，要用另外挑的那一組，不要讓程式庫自己換成最接近的。
func TestManyColors(t *testing.T) {
	l := newLab(t)
	u := l.open("admin.wang")
	for _, x := range []struct {
		profile     colorprofile.Profile
		light, dark palette
	}{{colorprofile.TrueColor, lightShades.all, darkShades.all}, {colorprofile.ANSI256, lightShades.some, darkShades.some}} {
		u.send(tea.ColorProfileMsg{Profile: x.profile})
		for _, p := range []palette{x.light, x.dark} {
			u.press("t")
			if v := u.m.View(); v.BackgroundColor != lipgloss.Color(p.page) || v.ForegroundColor != lipgloss.Color(p.ink) {
				t.Errorf("%s %s：底色是 %v，應該是 %s", x.profile, u.m.theme, v.BackgroundColor, p.page)
			}
		}
		u.press("t")
	}
}

// 只有 16 色的終端機，那 16 個顏色每個人設的都不一樣，所以只用黑、白和反白。
func TestSixteenColors(t *testing.T) {
	l := newLab(t)
	u := l.open("admin.wang")
	u.send(tea.ColorProfileMsg{Profile: colorprofile.ANSI})
	if p := paints(u.m.View().Content); p.ink+p.back > 0 || p.reverse != 1 {
		t.Errorf("自動的時候只能用反白：%+v", p)
	}
	for _, want := range []map[int]bool{{30: true, 107: true}, {97: true, 40: true}} { // 亮色是黑字白底，暗色反過來
		u.press("t")
		if p := paints(u.m.View().Content); !maps.Equal(p.basic, want) || p.reverse != 1 {
			t.Errorf("%s：%+v", u.m.theme, p)
		}
	}
}
