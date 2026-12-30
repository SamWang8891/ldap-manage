package web

import (
	"io/fs"
	"maps"
	"math"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"

	assets "ldapdesk/web"
)

// 瀏覽器碰到寫錯的 CSS 不會說，只會默默少掉一塊，所以在這裡先檢查。
func TestBaseCSS(t *testing.T) {
	b, err := fs.ReadFile(assets.FS, "static/base.css")
	if err != nil {
		t.Fatal(err)
	}
	css := regexp.MustCompile(`(?s)/\*.*?\*/`).ReplaceAllString(string(b), "")

	if a, b := strings.Count(css, "{"), strings.Count(css, "}"); a != b {
		t.Errorf("大括號對不起來：%d 個開、%d 個關", a, b)
	}
	for _, x := range []string{"@import", "//", "data:"} {
		if strings.Contains(css, x) {
			t.Errorf("不能從外面載入東西，CSP 也會擋，但是找到 %q", x)
		}
	}
	files := all(css, `url\("([^"]*)"\)`)
	if len(files) != strings.Count(css, "url(") || len(files) == 0 {
		t.Errorf("url() 裡面的檔名要用雙引號包起來，看得懂的只有 %q", files)
	}
	for _, f := range files {
		if _, err := fs.Stat(assets.FS, path.Join("static", f)); err != nil {
			t.Errorf("沒有這個檔案：%v", err)
		}
	}

	defined := all(css, `(--[a-z0-9-]+)\s*:`)
	for _, v := range all(css, `var\((--[a-z0-9-]+)`) {
		if !slices.Contains(defined, v) {
			t.Errorf("%s 沒有定義，用到它的那一行會整行失效", v)
		}
	}

	for _, font := range []string{`"Source Sans 3", "Noto Sans TC", "PingFang TC", "Microsoft JhengHei", sans-serif`, `"Source Code Pro", ui-monospace, monospace`} {
		if !strings.Contains(css, font) {
			t.Errorf("少了字型 %s", font)
		}
	}
}

// all 找出每一個符合的地方，回傳括號裡的那一段。
func all(s, pattern string) []string {
	var found []string
	for _, m := range regexp.MustCompile(pattern).FindAllStringSubmatch(s, -1) {
		found = append(found, m[1])
	}
	return found
}

var (
	comment = regexp.MustCompile(`(?s)/\*.*?\*/|\{\{/\*.*?\*/\}\}|<!--.*?-->`)
	color   = regexp.MustCompile(`(?i)#[0-9a-f]{3,8}\b|\b(?:rgb|hsl|hwb|lab|lch|oklab|oklch|color|color-mix)a?\(`)
	setting = regexp.MustCompile(`(--[a-z0-9-]+)\s*:\s*([^;}]+)`)
)

// read 讀包進執行檔的檔案，拿掉註解。
func read(t *testing.T, name string) string {
	t.Helper()
	b, err := fs.ReadFile(assets.FS, name)
	if err != nil {
		t.Fatal(err)
	}
	return comment.ReplaceAllString(string(b), "")
}

// colors 是 selector 那一段裡設定的顏色變數，例如 --ink → #14211F。
func colors(t *testing.T, file, selector string) map[string]string {
	t.Helper()
	_, rest, ok := strings.Cut(read(t, file), "\n"+selector+" {")
	if !ok {
		t.Fatalf("%s 裡沒有 %s", file, selector)
	}
	block, _, _ := strings.Cut(rest, "}")
	found := map[string]string{}
	for _, m := range setting.FindAllStringSubmatch(block, -1) {
		if color.MatchString(m[2]) {
			found[m[1]] = strings.TrimSpace(m[2])
		}
	}
	return found
}

// 顏色只能寫在 base.css 和 dark.css 的變數裡。別的地方直接寫的話，換成暗色時那一塊會留著亮色。
func TestColorsAreVariables(t *testing.T) {
	err := fs.WalkDir(assets.FS, ".", func(name string, d fs.DirEntry, err error) error {
		ext := path.Ext(name)
		if err != nil || d.IsDir() || ext != ".css" && ext != ".html" && ext != ".js" && ext != ".svg" || name == "static/icon.svg" {
			return err // 分頁上的小圖示不在頁面裡，用不到變數，它的顏色在亮的暗的底上都看得到
		}
		text := read(t, name)
		if name == "static/base.css" || name == "static/dark.css" {
			text = setting.ReplaceAllString(text, "")
		}
		for _, c := range color.FindAllString(text, -1) {
			t.Errorf("%s 裡直接寫了顏色 %s，要用 var(--…)", name, c)
		}
		if ext == ".html" {
			for _, bad := range []string{` style=`, "<style", " bgcolor=", " onclick=", " onsubmit="} {
				if strings.Contains(text, bad) {
					t.Errorf("%s 裡有 %s，CSP 會擋掉", name, strings.TrimSpace(bad))
				}
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

// 暗色漏掉一個，那個地方就會留著亮色。
func TestDarkHasEveryColor(t *testing.T) {
	light, dark := colors(t, "static/base.css", ":root"), colors(t, "static/dark.css", ":root")
	if len(light) == 0 {
		t.Fatal("base.css 的 :root 裡找不到顏色")
	}
	if a, b := slices.Sorted(maps.Keys(light)), slices.Sorted(maps.Keys(dark)); !slices.Equal(a, b) {
		t.Errorf("base.css 有 %q\ndark.css 有 %q", a, b)
	}
	if rest := setting.ReplaceAllString(read(t, "static/dark.css"), ""); strings.Count(rest, "{") != 1 {
		t.Error("dark.css 只能有 :root 的顏色，其他樣子寫在 base.css")
	}
}

// 字和底至少 4.5:1，框和圖形至少 3:1 (WCAG 2.1 AA)。
func TestContrast(t *testing.T) {
	const text, shape = 4.5, 3
	pairs := []struct {
		least  float64
		fronts string
		backs  string
	}{
		{text, "ink ink-soft ink-weak main bad", "page surface info-back bad-back chart-back"},
		{text, "ink ink-soft ink-weak", "off-back"},
		{text, "warn good", "page surface info-back"},
		{text, "warn", "warn-back"},
		{text, "ink ink-soft main good", "good-back"},
		{text, "fill-ink", "fill fill-hover danger"},
		{shape, "edge", "page surface info-back bad-back"},
		{shape, "fill danger", "page surface info-back bad-back"},
		{shape, "main bad good", "bad-band chart-back"},
	}
	for _, file := range []string{"static/base.css", "static/dark.css"} {
		c := colors(t, file, ":root")
		for _, p := range pairs {
			for front := range strings.FieldsSeq(p.fronts) {
				for back := range strings.FieldsSeq(p.backs) {
					if got := contrast(t, c["--"+front], c["--"+back]); got < p.least {
						t.Errorf("%s：%s 在 %s 上只有 %.2f:1，至少要 %.1f:1", file, front, back, got, p.least)
					}
				}
			}
		}
	}
	if got := contrast(t, "#000000", "#FFFFFF"); math.Abs(got-21) > 0.01 {
		t.Fatalf("黑和白應該是 21:1，算出來 %.2f:1", got)
	}
}

func contrast(t *testing.T, a, b string) float64 {
	t.Helper()
	x, y := luminance(t, a), luminance(t, b)
	return (max(x, y) + 0.05) / (min(x, y) + 0.05)
}

func luminance(t *testing.T, hex string) float64 {
	t.Helper()
	n, err := strconv.ParseUint(strings.TrimPrefix(hex, "#"), 16, 32)
	if err != nil || len(hex) != 7 {
		t.Fatalf("%q 不是 #RRGGBB", hex)
	}
	part := func(shift int) float64 {
		v := float64(n>>shift&0xFF) / 255
		if v <= 0.04045 {
			return v / 12.92
		}
		return math.Pow((v+0.055)/1.055, 2.4)
	}
	return 0.2126*part(16) + 0.7152*part(8) + 0.0722*part(0)
}
