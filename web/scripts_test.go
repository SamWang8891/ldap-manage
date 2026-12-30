package web_test

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"ldapdesk/internal/desk"
)

func node(t *testing.T, args ...string) string {
	t.Helper()
	if _, err := exec.LookPath("node"); err != nil {
		t.Skip("沒有 node，不檢查 JavaScript")
	}
	out, err := exec.Command("node", args...).CombinedOutput()
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	return string(out)
}

// 少一個括號，整支就一行都不會跑。頁面沒有 JavaScript 也能用，所以別的測試看不出來。
func TestScriptsParse(t *testing.T) {
	files, err := filepath.Glob("static/*.js")
	if err != nil || len(files) < 3 {
		t.Fatalf("找到 %v，%v", files, err)
	}
	for _, f := range files {
		node(t, "--check", f)
	}
}

// 換 tab：只換那一塊、上一頁、填到一半的、連不到的時候，用假的頁面跑一次。
func TestTabsOnPage(t *testing.T) {
	node(t, "testdata/tabs.js", "static/tabs.js")
}

// adminFunc 拿 admin.js 裡的一個函式出來單獨跑。
func adminFunc(t *testing.T, name string) string {
	t.Helper()
	src, err := os.ReadFile("static/admin.js")
	if err != nil {
		t.Fatal(err)
	}
	found := regexp.MustCompile(`(?ms)^function ` + name + `\(.*?^}`).Find(src)
	if found == nil {
		t.Fatalf("admin.js 裡沒有 %s", name)
	}
	return string(found)
}

// inChinese 和 inEnglish 是頁面上的 t，本來在 theme.js。
const (
	inChinese = "const t = (zh, en) => zh;\n"
	inEnglish = "const t = (zh, en) => en;\n"
)

// 時間軸的說明是頁面上的 <title>，第一行是標題，下面一行一項。拆錯的話字會跑到別格。
func TestTimelineTip(t *testing.T) {
	const page = `
const made = (tag) => ({ tag, on: [], append(...all) { this.on.push(...all); }, classList: { toggle(name, yes) { made.bad = yes; } } });
const document = { createElement: made }, tip = { replaceChildren(...all) { this.on = all; } };
const say = (text) => {
  let left = { textContent: text, classList: { contains: () => true }, remove() { left = null; } };
  const mark = { dataset: {}, querySelector: () => left, classList: { toggle() {}, contains: () => true } };
  const read = () => { explain(mark); return [tip.on[0].textContent, ...tip.on[1].on.map((x) => x.tag + "=" + x.textContent)].join("|"); };
  const first = read();
  if (left || read() !== first) throw new Error("第二次不一樣，或瀏覽器自己的小字還在");
  return first;
};
`
	explain := adminFunc(t, "explain")
	for _, x := range []struct{ lang, text, want string }{
		{inChinese, "密碼錯誤\n時間：13:31:07\n來源 IP：2001:db8::1 (服務主機)", "密碼錯誤|dt=時間|dd=13:31:07|dt=來源 IP|dd=2001:db8::1 (服務主機)"},
		{inEnglish, "2 failed\nService: Files: old\n1:31:07 PM: Wrong password, 192.0.2.1", "2 failed|dt=Service|dd=Files: old|dt=1:31:07 PM|dd=Wrong password, 192.0.2.1"},
	} {
		text, err := json.Marshal(x.text)
		if err != nil {
			t.Fatal(err)
		}
		if got := strings.TrimSpace(node(t, "-e", x.lang+explain+page+"console.log(say("+string(text)+"))")); got != x.want {
			t.Errorf("拆成 %s\n應該是 %s", got, x.want)
		}
	}
}

// 邊打邊找的結果要和按 Enter 之後一樣。
func TestSearchIsTheSame(t *testing.T) {
	matches := adminFunc(t, "matches")
	const wu, wang, bare = "zh.wu\n吳志豪\nzh.wu@branch.example.org", "amy.wang\nwang amy\namy@example.org", "svc\n沒有信箱\n"
	cases := [][2]string{{wu, ""}, {wu, "  "}, {wu, "志豪"}, {wu, "吳 志豪"}, {wu, "豪 吳"}, {wu, "ＺＨ．ＷＵ"}, {wu, "ZH.WU"}, {wu, "org"}, {wu, "branch."}, {wu, "@branch"},
		{wu, "zh.wu@branch.example.org"}, {wu, "zh.wu@example.org"}, {wang, "Wang Amy"}, {wang, "amy\u3000wang"}, {wang, "example"}, {wang, "amy@"}, {bare, "信箱"}, {bare, "@"}}
	data, err := json.Marshal(cases)
	if err != nil {
		t.Fatal(err)
	}
	var got []bool
	if err := json.Unmarshal([]byte(node(t, "-e", matches+"\nconsole.log(JSON.stringify("+string(data)+".map(([all, typed]) => matches(all, typed))))")), &got); err != nil {
		t.Fatal(err)
	}
	for i, c := range cases {
		if want := (desk.Item{Find: c[0]}).Match(c[1]); got[i] != want {
			t.Errorf("在 %q 裡找 %q：網頁說 %v，程式說 %v", c[0], c[1], got[i], want)
		}
	}
}

// 還沒填完只說還差什麼，不先唸他。
func TestSaysWhatIsMissing(t *testing.T) {
	lacking := adminFunc(t, "lacking")
	for args, want := range map[string][2]string{
		`"", "", ""`:           {"未填：姓、名、帳號", "Missing: Last name, First name, Username"},
		`"陳", "", ""`:          {"未填：名、帳號", "Missing: First name, Username"},
		`"陳", "怡君", ""`:        {"未填：帳號", "Missing: Username"},
		`"陳", "怡君", "yj.chen"`: {"", ""},
		`"陳怡君", "", ""`:        {"姓和名請分開填寫", "Enter first and last name separately"},
		`"陳怡君", "", "yj.chen"`: {"姓和名請分開填寫", "Enter first and last name separately"},
		`"歐陽", "", ""`:         {"未填：名、帳號", "Missing: First name, Username"}, // 複姓和英文的姓本來就長
		`"Anderson", "", ""`:   {"未填：名、帳號", "Missing: First name, Username"},
	} {
		for i, say := range []string{inChinese, inEnglish} {
			if got := strings.TrimSpace(node(t, "-e", say+lacking+"\nconsole.log(lacking("+args+"))")); got != want[i] {
				t.Errorf("%s 說「%s」，應該是「%s」", args, got, want[i])
			}
		}
	}
}

// 換角色：新角色的都勾，舊角色才有的拿掉，另外加的留著。和沒有 JavaScript 的時候 (admin.takeRole) 一樣。
func TestTicksFollowTheRole(t *testing.T) {
	ticks := adminFunc(t, "ticks")
	for args, want := range map[string]string{
		`["a","b","nas"], ["a","b"], ["a","b","c"]`: "a,b,c,nas",
		`["a","b","c","nas"], ["a","b","c"], ["a"]`: "a,nas",
		`["nas"], [], ["a"]`:                        "a,nas",
		`["a","nas"], ["a"], []`:                    "nas",
	} {
		if got := strings.TrimSpace(node(t, "-e", ticks+"\nconsole.log(ticks("+args+").sort().join())")); got != want {
			t.Errorf("%s 勾了 %s，應該是 %s", args, got, want)
		}
	}
}
