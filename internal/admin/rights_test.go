package admin

import (
	"cmp"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"ldapdesk/internal/loginlog"
)

// 四種角色加上 cn=admin 各看得到什麼。規則在 SPEC.md 第 5 節和第 10.2 節，不是照程式現在的樣子抄的。
func TestRoles(t *testing.T) {
	type who struct {
		user, role string
		orgs       []string // 管哪些組織，- 是不在任何組織底下的
		admin      bool
		create     bool
		buttons    map[string]string // 帳號 → 他的頁面上有的按鈕，- 是打不開
	}
	const (
		all    = "編輯 產生密碼連結 停用帳號 選擇服務 更新服務"
		rights = "變更管理權限" // 系統管理員在「服務」那一頁多這一個
	)
	root := map[string]string{
		"jh.lin": all, "mgr.mei": all, "desk.lee": all, "yiting.chen": all, "admin.two": all, "branch.mgr": all, "branch.amy": all,
		"ming.wang":         "編輯 產生密碼連結 停用帳號 加入受保護 更新服務", // 他有 sudo，但是組織管理員還能重設他的密碼
		"disabled":          "編輯 刪除使用者 恢復帳號",             // 停用做完了才能刪
		"create_incomplete": "編輯 停用帳號 完成建立",
		"half_disabled":     "編輯 完成停用 恢復帳號",
		"half_samba_only":   "編輯 產生密碼連結 完成停用 啟用 Samba 更新服務",
		"outside_org":       "編輯 產生密碼連結 停用帳號 移動到組織 更新服務",
		"group_broken":      "編輯 產生密碼連結 停用帳號 重新加入群組 更新服務",
		"protected_broken":  "編輯 產生密碼連結 停用帳號 重新加入群組 更新服務",
		"missing_class":     "編輯 產生密碼連結 停用帳號 補上缺少的屬性 更新服務",
		"missing_name":      "編輯 產生密碼連結 停用帳號 補齊資料 更新服務",
		"must_change":       "編輯 停用帳號 連結遺失，重新產生 更新服務",
		"not.there":         "-",
	}
	mine := func(change map[string]string) map[string]string {
		out := map[string]string{}
		for k, v := range root {
			out[k] = v
		}
		for k, v := range change {
			out[k] = v
		}
		return out
	}
	for _, x := range []who{
		{"admin", "LDAP 管理帳號", []string{"hq", "branch", ""}, true, true, mine(map[string]string{"admin.wang": "編輯 產生密碼連結 停用帳號 更新服務"})},
		{"admin.wang", "系統管理員", []string{"hq", "branch", ""}, true, true, mine(map[string]string{"admin.wang": "編輯 更新服務"})}, // 不能停用自己、不能幫自己產生連結
		{"mgr.mei", "總部組織管理員", []string{"hq"}, false, true, map[string]string{
			"jh.lin": all, "desk.lee": all, "mgr.mei": "編輯 選擇服務 更新服務",
			"yiting.chen": "", "admin.two": "", "admin.wang": "", "protected_broken": "",
			"branch.mgr": "-", "branch.amy": "-", "outside_org": "-", "not.there": "-",
			"ming.wang": "編輯 產生密碼連結 停用帳號 更新服務", "disabled": "編輯 恢復帳號", "create_incomplete": "編輯 停用帳號 完成建立",
			"half_disabled": "編輯 完成停用 恢復帳號", "half_samba_only": "編輯 產生密碼連結 完成停用 啟用 Samba 更新服務",
			"group_broken": "編輯 產生密碼連結 停用帳號 重新加入群組 更新服務", "missing_class": "編輯 產生密碼連結 停用帳號 更新服務",
		}},
		{"desk.lee", "總部 Helpdesk", []string{"hq"}, false, false, map[string]string{
			"jh.lin": "產生密碼連結", "ming.wang": "產生密碼連結", "half_samba_only": "產生密碼連結", "group_broken": "產生密碼連結", "missing_class": "產生密碼連結", "missing_name": "產生密碼連結", "must_change": "連結遺失，重新產生",
			"desk.lee": "", "mgr.mei": "", "yiting.chen": "", "admin.wang": "", "protected_broken": "", "disabled": "", "create_incomplete": "", "half_disabled": "",
			"branch.mgr": "-", "branch.amy": "-", "outside_org": "-", "not.there": "-",
		}},
		{"branch.mgr", "分部組織管理員", []string{"branch"}, false, true, map[string]string{
			"branch.amy": all, "branch.mgr": "編輯 選擇服務 更新服務",
			"jh.lin": "-", "mgr.mei": "-", "admin.wang": "-", "locked": "-", "outside_org": "-", "not.there": "-",
		}},
	} {
		t.Run(x.user, func(t *testing.T) {
			l := newLab(t)
			l.gaveLink("must_change")
			b := l.as(x.user)

			menu := []string{"使用者"}
			if x.admin {
				menu = append(menu, "群組", "登入紀錄", "操作紀錄", "系統檢查", "進階")
			} else if x.create {
				menu = append(menu, "批次編輯")
			}
			var got []string
			nav := b.one("主選單", func(n *node) bool { return n.attrs["aria-label"] == "主選單" })
			for _, a := range nav.all(func(n *node) bool { return n.tag == "a" }) {
				got = append(got, a.menuName())
			}
			if !slices.Equal(got, menu) {
				t.Errorf("選單是 %q", got)
			}
			if role := b.role(); role != x.role {
				t.Errorf("角色寫成 %s", role)
			}

			s, err := l.root.Load()
			l.ok(err)
			var want []string
			for _, p := range s.People {
				if slices.Contains(x.orgs, p.Org) && !isMine(p.UID) {
					want = append(want, p.UID)
				}
			}
			got = b.names()
			slices.Sort(got)
			slices.Sort(want)
			if !slices.Equal(got, want) {
				t.Errorf("名單是 %q\n應該是 %q", got, want)
			}
			if got := slices.Contains(b.buttons(), "新增"); got != x.create {
				t.Errorf("有沒有「新增」：%v", got)
			}
			if got := len(b.page.all(func(n *node) bool { return n.tag == "nav" && n.attrs["aria-label"] == "組織" })) == 1; got != (len(x.orgs) > 1) {
				t.Errorf("可以選組織：%v", got)
			}
			health := b.page.all(func(n *node) bool { return n.class("health") })
			if got := len(health) == 1 && strings.Contains(health[0].String(), "個警告"); got != x.admin || len(health) > 1 {
				t.Errorf("看得到系統檢查有幾個問題：%v", health)
			}

			for uid, want := range x.buttons {
				b.open("/people/" + uid)
				if want == "-" {
					if x.admin { // 系統管理員什麼人都看得到
						b.want(404, "找不到使用者："+uid, "返回使用者").not("不屬於你管理的組織")
					} else { // 沒有這個人和不歸他管的要說一樣的，不然試得出有沒有這個人
						b.want(404, "找不到使用者 "+uid+"，或不屬於你管理的組織", "返回使用者")
					}
					continue
				}
				b.want(200)
				if got := b.actions(); got != want {
					t.Errorf("%s 的按鈕是 %q，應該是 %q", uid, got, want)
				}
				tabs := ""
				switch {
				case x.admin:
					tabs = "總覽 服務 登入紀錄 操作紀錄 屬性"
				case x.create:
					tabs = "總覽 屬性"
				}
				if got := b.tabs(); got != tabs {
					t.Errorf("%s 可以看的是 %q，應該是 %q", uid, got, tabs)
				}
				if ticks := len(b.page.all(func(n *node) bool { return n.attrs["name"] == "now" })) > 0; ticks != strings.Contains(want, "更新服務") {
					t.Errorf("%s 的服務可以勾：%v", uid, ticks)
				}
				// 什麼都不能做的都要說為什麼，或是要找誰
				if want == "" && uid != x.user && !onlyAdmin.MatchString(b.main()) && !askManager.MatchString(b.main()) {
					t.Errorf("%s 的頁面沒有說誰能處理：%s", uid, b.main())
				}
				for _, only := range []string{"登入，近 2 小時", "最近登入", "全部登入紀錄", "來源 IP"} {
					if got := strings.Contains(b.page.String(), only); got != x.admin {
						t.Errorf("%s 的頁面有沒有「%s」：%v", uid, only, got)
					}
				}
				// 另外三頁只有系統管理員有。別人自己打網址，看到的是總覽，不能多出什麼
				for tab, only := range map[string]string{"services": "管理權限", "logins": "登入，近 2 小時", "audit": "只包含透過 ldapdesk 的變更"} {
					b.open("/people/" + uid + "?tab=" + tab).want(200)
					if got := strings.Contains(b.main(), "\n"+only+"\n") || strings.HasSuffix(b.main(), "\n"+only); got != x.admin {
						t.Errorf("%s 的 %s 有沒有「%s」：%v", uid, tab, only, got)
					}
					if got := strings.Contains(b.page.String(), rights); got != (x.admin && tab == "services" && !slices.Contains([]string{"disabled", "create_incomplete", "half_disabled"}, uid)) {
						t.Errorf("%s 的 %s 有沒有「%s」：%v", uid, tab, rights, got)
					}
					if got := b.actions(); !x.admin && got != want || b.tabs() != tabs {
						t.Errorf("%s 的 %s 按鈕是 %q，可以看的是 %q", uid, tab, got, b.tabs())
					}
				}
			}

			for i, page := range []string{"/groups", "/logins", "/audit", "/server"} {
				if b.open(page); x.admin {
					b.want(200)
					if on := b.one("現在這一頁", func(n *node) bool { return n.attrs["aria-current"] == "page" }).menuName(); on != menu[i+1] {
						t.Errorf("在 %s，選單標的是 %s", page, on)
					}
				} else {
					b.want(403, "權限不足", "需要系統管理員權限", "返回使用者")
				}
			}
			for _, page := range []string{"/people/jh.lin/rename", "/people/branch.amy/rename", "/entry?dn=" + url.QueryEscape(l.cfg.Access.Admins),
				"/entry/file?field=jpegPhoto&dn=" + url.QueryEscape(l.dn("hq", "jh.lin")), "/groups/new"} {
				if b.open(page); x.admin {
					b.want(200)
				} else if b.code != 403 && b.code != 404 {
					t.Errorf("%s 打得開 %s：%d", x.user, page, b.code)
				}
			}
			// 全部欄位：系統管理員可以改，組織管理員只能看自己組織的人，helpdesk 不行
			for uid, org := range map[string]string{"jh.lin": "hq", "admin.wang": "hq", "branch.amy": "branch"} {
				switch b.open("/people/" + uid + "/fields"); {
				case x.admin:
					b.want(200, "預覽")
				case !slices.Contains(x.orgs, org):
					b.want(404, "找不到使用者 "+uid)
				case x.create:
					b.want(200, "唯讀。變更請聯絡系統管理員").not("預覽")
				default:
					b.want(403, "需要組織管理員權限")
				}
			}
			if b.open("/people/new"); x.create {
				b.want(200, "新增使用者")
			} else {
				b.want(403, "需要組織管理員權限，且只能新增到你管理的組織")
			}
		})
	}
}

// actions 是一個人的頁面上可以做的，不含每一頁都有的。只有圖示的按鈕看它的名字，才不會漏掉。
func (b *browser) actions() string {
	var out []string
	for _, n := range b.page.all(func(n *node) bool {
		f := n.up("form")
		return n.visible() && !n.has("disabled") && (n.tag == "button" || n.tag == "a" && n.class("button")) && (f == nil || !f.class("theme") && !f.class("lang"))
	}) {
		if name := cmp.Or(n.String(), n.attrs["aria-label"]); !slices.Contains([]string{"登出", "搜尋", "新增", "關閉"}, name) {
			out = append(out, name)
		}
	}
	return strings.Join(out, " ")
}

// role 是標題列寫的，登入的人是什麼角色。
func (b *browser) role() string {
	b.t.Helper()
	return b.one("角色", func(n *node) bool { return n.class("muted") && n.up("span") != nil && n.up("span").class("me") }).String()
}

// tabs 是一個人的頁面上可以選的那幾頁，沒有得選是空的。
func (b *browser) tabs() string {
	var out []string
	for _, n := range b.page.all(func(n *node) bool { return n.tag == "a" && n.up("nav") != nil && n.up("nav").class("tabs") }) {
		out = append(out, n.String())
	}
	return strings.Join(out, " ")
}

// menuName 是主選單的這個連結叫什麼，不含旁邊有幾個問題。
func (n *node) menuName() string {
	return n.all(func(n *node) bool { return n.class("name") })[0].String()
}

// onlyAdmin 是「需要系統管理員權限。請聯絡王小山 (admin.wang)」，一樣要有名字。
var onlyAdmin = regexp.MustCompile(`(?m)需要(?:組織管理員或)?系統管理員權限。請聯絡[^。\n]+$`)

// askManager 是接在說明後面的「請聯絡組織管理員許美 (mgr.mei)」。別的測試可能剛好多加了組織管理員，所以不看是哪幾個人，但是一定要有名字。
// 每一頁都有的「變更服務請聯絡組織管理員…」不算，那不是在說這個問題。
var askManager = regexp.MustCompile(`(?m)(?:^|。)請聯絡組織管理員[^。\n]+$`)

// 看得到問題、但是不能修的人，要知道去找誰。只看到「可以恢復」卻沒有按鈕，他不知道是自己找不到還是不能做。
func TestWhoCanFix(t *testing.T) {
	l := newLab(t)
	denied, locked := l.person("hq", "mantis"), l.person("hq", "mantis")
	l.logins(loginlog.Event{At: l.now().Add(-time.Minute), UID: denied, App: "gitlab", What: loginlog.NotFound})
	l.lock(locked)
	l.gaveLink("must_change")
	desk, boss := l.as("desk.lee"), l.as("mgr.mei")
	for name, uid := range map[string]string{
		"已停用": "disabled", "停用未完成": "half_disabled", "Samba 已停用": "half_samba_only", "建立未完成": "create_incomplete",
		"群組未生效": "group_broken", "資料不完整": "missing_name", "沒有服務": "jh.lin", "沒有權限": denied,
	} {
		if desk.open("/people/" + uid).want(200); len(askManager.FindAllString(desk.main(), -1)) != 1 {
			t.Errorf("%s：helpdesk 看到 %s", name, desk.main())
		}
		boss.open("/people/" + uid).want(200).not("請聯絡") // 他自己就能修
	}
	for name, uid := range map[string]string{
		"他修得了的": locked, "已經寫了要找誰": "missing_class", "沒有人能直接修的": "samba_old", "還沒設密碼": "must_change", "受保護的，下面已經說了": "yiting.chen",
	} {
		if desk.open("/people/" + uid).want(200); askManager.MatchString(desk.main()) || strings.Contains(desk.main(), "請聯絡系統管理員") {
			t.Errorf("%s：不用再說找誰 %s", name, desk.main())
		}
	}
}

// names 是名單上看得到的帳號，不含測試自己建的，因為別的測試同時在加人刪人。
func (b *browser) names() []string {
	var out []string
	for _, n := range b.page.all(func(n *node) bool { return n.class("item") && n.visible() }) {
		uid := n.all(func(n *node) bool { return n.class("mono") })[0].String()
		if !isMine(uid) {
			out = append(out, uid)
		}
	}
	return out
}

// 按鈕藏起來不算擋住。直接送表單，不能做的也要擋，而且 LDAP 裡一個字都不能變。
func TestDirectPost(t *testing.T) {
	services := url.Values{"now": {"gitlab"}}
	duty := url.Values{"form": {"duties"}, "now": {"admin"}}
	move := url.Values{"form": {"move"}, "org": {"branch"}}
	name := url.Values{"form": {"names"}, "sn": {"別"}, "had_sn": {"林"}}
	create := url.Values{"org": {"hq"}, "sn": {"新"}, "given_name": {"人"}, "uid": {"t.direct"}}
	field := url.Values{"seen.title": {"e3b0c44298fc"}, "title": {"壞人"}} // 本來沒有填
	for _, x := range []struct {
		user, path string
		form       url.Values
		code       int
	}{
		{"desk.lee", "/people/jh.lin/disable", nil, 403},
		{"desk.lee", "/people/disabled/restore", nil, 403},
		{"desk.lee", "/people/jh.lin/services", services, 403},
		{"desk.lee", "/people/jh.lin/edit", name, 403},
		{"desk.lee", "/people/jh.lin/edit", move, 403},
		{"desk.lee", "/people/jh.lin/edit", duty, 403},
		{"desk.lee", "/people/create_incomplete/fix/create_incomplete?do=continue", nil, 403},
		{"desk.lee", "/people/half_samba_only/fix/half_disabled?do=enable_samba", nil, 403},
		{"desk.lee", "/people/mgr.mei/link", nil, 403},
		{"desk.lee", "/people/yiting.chen/link", nil, 403},
		{"desk.lee", "/people/branch.amy/link", nil, 404},
		{"desk.lee", "/people/new", create, 403},

		{"mgr.mei", "/people/jh.lin/edit", move, 403},
		{"mgr.mei", "/people/jh.lin/edit", duty, 403},
		{"mgr.mei", "/people/jh.lin/services", url.Values{"now": {"harbor-admins"}}, 403},
		{"mgr.mei", "/people/yiting.chen/disable", nil, 403},
		{"mgr.mei", "/people/admin.two/link", nil, 403},
		{"mgr.mei", "/people/admin.two/services", services, 403},
		{"mgr.mei", "/people/branch.amy/disable", nil, 404},
		{"mgr.mei", "/people/branch.amy/services", services, 404},
		{"mgr.mei", "/people/missing_class/fix/missing_class?do=fill", nil, 403},
		{"mgr.mei", "/people/mgr.mei/disable", nil, 200}, // 不能停用自己。回自己的頁面說為什麼
		{"mgr.mei", "/people/mgr.mei/link", nil, 200},
		{"mgr.mei", "/people/new", url.Values{"org": {"branch"}, "sn": {"新"}, "given_name": {"人"}, "uid": {"t.direct"}}, 403},

		{"branch.mgr", "/people/jh.lin/link", nil, 404},
		{"branch.mgr", "/people/jh.lin/edit", name, 404},
		{"branch.mgr", "/people/new", create, 403},

		{"mgr.mei", "/people/jh.lin/fields", field, 403},
		{"mgr.mei", "/entry?dn=uid%3Djh.lin%2Cou%3Dhq%2Cdc%3Dexample%2Cdc%3Dorg", field, 403},
		{"mgr.mei", "/entry/file?field=jpegPhoto&dn=uid%3Djh.lin%2Cou%3Dhq%2Cdc%3Dexample%2Cdc%3Dorg", url.Values{"remove": {"x"}}, 403},
		{"mgr.mei", "/people/jh.lin/rename", url.Values{"uid": {"t.direct"}}, 403},
		{"mgr.mei", "/groups/new", url.Values{"cn": {"t.direct"}}, 403},
		{"mgr.mei", "/groups/delete?dn=cn%3Dlinux-team", nil, 403},
		{"desk.lee", "/people/jh.lin/fields", field, 403},

		{"admin.wang", "/people/admin.wang/rename", url.Values{"uid": {"t.direct"}}, 200},
		{"admin.wang", "/people/admin.wang/disable", nil, 200},
		{"admin.wang", "/people/not.there/disable", nil, 404},

		// 只能看的頁面和沒有的網址
		{"admin.wang", "/groups", nil, 404},
		{"admin.wang", "/people", nil, 404},
		{"admin.wang", "/people/jh.lin", nil, 404},
		{"admin.wang", "/nothing", nil, 404},
	} {
		t.Run(x.user+x.path, func(t *testing.T) {
			l := newLab(t)
			b := l.as(x.user)
			uid := strings.Split(x.path+"//", "/")[2]
			before := l.raw(uid)
			b.post(x.path, x.form)
			if b.code != x.code {
				t.Errorf("得到 %d，應該是 %d：%s", b.code, x.code, b.page)
			}
			if after := l.raw(uid); after != before {
				t.Errorf("LDAP 被改了：\n%s\n%s", before, after)
			}
			if a := l.audits(uid); len(a) > 0 {
				t.Errorf("寫了操作紀錄：%+v", a)
			}
			if l.raw("t.direct") != "" {
				t.Error("建了一個人")
			}
		})
	}
}

// 自己打網址來的，不能用的要說為什麼，也要有路回去，不能給他一個按了才說不行的表單。
func TestTypedAddress(t *testing.T) {
	l := newLab(t)
	for user, pages := range map[string]map[string]int{
		"desk.lee": {
			"/people/jh.lin/edit": 403, "/people/jh.lin/disable": 403, "/people/disabled/restore": 403, "/people/mgr.mei/link": 403,
			"/people/half_samba_only/fix/half_disabled?do=enable_samba": 403, "/people/branch.amy/edit": 404,
		},
		"mgr.mei":    {"/people/yiting.chen/edit": 403, "/people/yiting.chen/disable": 403, "/people/admin.two/link": 403, "/people/branch.amy/edit": 404},
		"branch.mgr": {"/people/jh.lin/edit": 404, "/people/jh.lin/disable": 404},
	} {
		b := l.as(user)
		for page, code := range pages {
			title := map[int]string{403: "權限不足", 404: "找不到"}[code]
			b.open(page).want(code, title, "返回使用者頁面")
		}
	}
}

// 可以做的，直接送表單也一定先停在確認頁，不會馬上做。沒有壞處的除外，看 TestDirectPostLight。
func TestDirectPostAsksFirst(t *testing.T) {
	for _, x := range []struct {
		user, path string // - 是測試自己建的人，有 GitLab
		form       url.Values
		button     string
	}{
		{"desk.lee", "/people/-/link", nil, "產生密碼連結"},
		{"mgr.mei", "/people/-/disable", nil, "停用帳號"},
		{"mgr.mei", "/people/disabled/restore", nil, "恢復帳號"},
		{"mgr.mei", "/people/-/services", url.Values{"had": {"gitlab"}, "now": {"vpn"}}, "更新服務"}, // 有加也有移出
		{"mgr.mei", "/people/-/services", url.Values{"had": {"gitlab"}}, "更新服務"},
		{"admin.wang", "/people/-/services", url.Values{"now": {"harbor-admins"}}, "更新服務"},                                                 // 只有加，但是有要先知道的事
		{"admin.wang", "/people/-/edit", url.Values{"sn": {"別"}, "had_sn": {"測"}, "mail": {"t.asks@example.org"}, "had_mail": {""}}, "儲存"}, // 改了 email，有的服務會認不出他
		{"admin.wang", "/people/-/edit", url.Values{"form": {"move"}, "org": {"branch"}}, "移至分部"},
		{"admin.wang", "/people/-/edit", url.Values{"form": {"duties"}, "now": {"helpdesk:hq"}}, "變更管理權限"},
		{"admin.wang", "/people/-/fields", url.Values{"seen.title": {"e3b0c44298fc"}, "title": {"維護"}}, "儲存"},
		{"admin.wang", "/people/-/rename", url.Values{"uid": {"t.asks"}}, "改為 t.asks"},
		{"admin.wang", "/groups/new", url.Values{"cn": {"t.asks"}}, "新增群組"},
		{"branch.mgr", "/people/new", url.Values{"org": {"branch"}, "sn": {"新"}, "given_name": {"人"}, "uid": {"t.asks"}}, "建立帳號"},
	} {
		t.Run(x.user+x.path+x.button, func(t *testing.T) {
			l := newLab(t)
			b := l.as(x.user)
			uid := strings.Split(x.path, "/")[2]
			if uid == "-" {
				uid = l.person("hq", "gitlab")
			}
			before, had, one := l.raw(uid), 0, !strings.HasSuffix(x.path, "/new")
			if one {
				had = len(l.services(uid))
			}
			b.post(strings.Replace(x.path, "-", uid, 1), x.form).want(200, "將執行")
			if got := b.id("plan").all(func(n *node) bool { return n.tag == "button" }); len(got) != 1 || got[0].String() != x.button {
				t.Errorf("確認頁的按鈕是 %q", b.buttons())
			}
			if after := l.raw(uid); after != before {
				t.Errorf("還沒按就改了：\n%s\n%s", before, after)
			}
			if one && len(l.services(uid)) != had {
				t.Errorf("還沒按服務就變成 %v", l.services(uid))
			}
			if len(l.audits(uid)) != 0 || len(l.audits("t.asks")) != 0 || l.raw("t.asks") != "" {
				t.Error("還沒按就做了")
			}
		})
	}
}

// 做了沒有壞處的，送出表單就做，結果在他的頁面上。用打開網址的不行，那可能只是瀏覽器先載入，或是別的網站放的連結。
func TestDirectPostLight(t *testing.T) {
	for _, x := range []struct {
		path string
		form url.Values
		done string
	}{
		{"/services", url.Values{"had": {"gitlab"}, "now": {"gitlab", "vpn"}}, " 的服務已更新"},
		{"/edit", url.Values{"given_name": {"試"}, "had_given_name": {"試"}, "sn": {"測"}, "had_sn": {"別"}}, " 的資料已更新"},
	} {
		t.Run(x.path, func(t *testing.T) {
			l := newLab(t)
			uid := l.personWith("hq", map[string][]string{"sn": {"別"}, "givenName": {"試"}, "displayName": {"別試"}}, "gitlab")
			b := l.as("mgr.mei")
			before := l.raw(uid)
			b.open("/people/" + uid + x.path + "?" + x.form.Encode()).want(200)
			if l.raw(uid) != before || len(l.services(uid)) != 1 || len(l.audits(uid)) != 0 {
				t.Error("只是打開網址就做了")
			}
			if b.post("/people/"+uid+x.path, x.form).want(200, " ("+uid+")"+x.done); b.at.Path != "/people/"+uid {
				t.Errorf("做完在 %s", b.where())
			}
			if a := l.audits(uid); len(a) != 1 || a[0].Actor != "mgr.mei" || a[0].Result != "ok" {
				t.Errorf("操作紀錄是 %+v", a)
			}
			if _, p := l.look(uid); (p.SN == "測") == (len(l.services(uid)) == 2) { // 只做了送出去的那一件
				t.Errorf("姓是 %s，服務是 %v", p.SN, l.services(uid))
			}
		})
	}
}
