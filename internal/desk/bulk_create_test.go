package desk

import (
	"fmt"
	"slices"
	"strconv"
	"strings"
	"testing"

	"ldapdesk/internal/directory"
	"ldapdesk/internal/store"
)

// newLines 準備幾個還沒有人用的帳號，測試結束就刪掉。
func (l *lab) newLines(n int, services ...string) (list []NewLine, uids []string) {
	l.t.Helper()
	for i := range n {
		uid := fmt.Sprintf("m%04d", serial.Add(1))
		l.t.Cleanup(func() { l.wipe(uid) })
		list = append(list, NewLine{NewPerson{Org: "hq", SN: "多", GivenName: uid, UID: uid, Services: services}, i + 2})
		uids = append(uids, uid)
	}
	return list, uids
}

func TestCreateMany(t *testing.T) {
	l := newLab(t)
	list, uids := l.newLines(3, "mantis")
	list[1].Services, list[2].UID = nil, " "+strings.ToUpper(uids[2])
	mei := l.as("mgr.mei")
	wrong, err := mei.CheckMany(list)
	l.ok(err)
	if len(wrong) > 0 {
		t.Fatalf("應該都可以：%+v", wrong)
	}
	plan, err := mei.CreateMany(list)
	l.ok(err)
	name := func(i int) string { return "多" + uids[i] + " (" + uids[i] + ")" }
	l.same("會做什麼", plan.Will, name(0)+"：總部，Mantis", name(1)+"：總部，沒有服務", name(2)+"：總部，Mantis",
		"每個人會有自己的連結，做完的那一頁可以一個一個複製，傳給他們設密碼")
	l.same("提醒", plan.Warn, "還沒有任何服務，設好密碼也進不去任何地方："+name(1))
	if plan.Title != "新增 3 個人" || plan.Button != "建立 3 個帳號" {
		t.Errorf("得到 %s、%s", plan.Title, plan.Button)
	}

	r := l.run(plan, nil)
	if r.Title != "3 個人的帳號建好了" || len(r.Made) != 3 || !r.Link.Empty() {
		t.Fatalf("得到 %s，%d 個人", r.Title, len(r.Made))
	}
	links := map[string]bool{}
	for i, m := range r.Made {
		if m.Line != i+2 || m.UID != uids[i] || m.Name != name(i) || !m.Report.OK() {
			t.Errorf("第 %d 個得到 %+v", i, m)
		}
		claims := l.open(m.Report)
		if claims.UID != uids[i] || !claims.New || !strings.Contains(m.Report.Message.Reveal(), m.Report.Link.Reveal()) {
			t.Errorf("%s 的連結是 %s 的", uids[i], claims.UID)
		}
		links[m.Report.Link.Reveal()] = true
		if ok, must := l.can(uids[i], claims.Password); !ok || !must {
			t.Errorf("%s 的一次性密碼登入 %v，要先改 %v", uids[i], ok, must)
		}
		_, p := l.look(uids[i])
		if p.Mark != nil || p.UIDNumber == 0 {
			t.Errorf("%s 沒有建完：%+v", uids[i], p)
		}
		got, err := l.store.Audits(store.AuditQuery{Targets: []string{uids[i]}})
		l.ok(err)
		if len(got) != 1 || got[0].Action != actCreate || got[0].Result != "ok" || strings.Contains(got[0].Detail, "http") {
			t.Errorf("%s 的操作紀錄得到 %+v", uids[i], got)
		}
	}
	if len(links) != 3 {
		t.Error("每個人的連結要不一樣")
	}
	s, _ := l.look(uids[0])
	if g := s.ServiceGroup("mantis"); !g.Has(l.hq(uids[0])[0]) || g.Has(l.hq(uids[1])[0]) {
		t.Error("服務不對")
	}
	if all, err := l.store.Audits(store.AuditQuery{}); err != nil || len(all) != 3 {
		t.Errorf("操作紀錄有 %d 筆，一個人一筆：%v", len(all), err)
	}
	// 按兩次不會再建一次
	if r := plan.Run(); !r.Nothing || r.Title != "帳號都沒有建立" || !strings.Contains(r.Err.Error(), "第 2 行：這個帳號已經有人用了") {
		t.Errorf("得到 %s %v", r.Title, r.Err)
	}
}

func TestCheckMany(t *testing.T) {
	l := newLab(t)
	list, uids := l.newLines(10, "mantis")
	other := l.person("hq")
	l.ok(l.root.Modify(l.hq(other)[0], directory.Replace("mail", strings.ToUpper(uids[9])+"@example.org")))
	list[0].UID = "admin.wang"
	list[1].UID, list[1].SN, list[1].GivenName = "1x", " ", strings.Repeat("長", 61)
	list[3].UID = strings.ToUpper(uids[2])
	list[4].Org, list[4].SN = "branch", ""
	list[5].Org = ""
	list[6].Services = []string{"harbor-admins", "mantis"}
	list[7].Services = []string{"nope"}
	list[8].UID = l.person("branch")
	list[2].Line, list[3].Line = 40, 41
	number, err := strconv.Atoi(list[8].UID[1:])
	l.ok(err)
	last, err := strconv.Atoi(uids[9][1:])
	l.ok(err)
	got, err := l.as("mgr.mei").CheckMany(list)
	l.ok(err)
	var say []string
	for _, w := range got {
		say = append(say, fmt.Sprintf("%d %s %s", w.Line, w.Field, w.Text))
	}
	l.same("問題", say,
		"2 uid 這個帳號已經有人用了：王小山 (admin.wang)。可以用 admin.wang2",
		"3 sn 姓不能空白", "3 given_name 名太長了，最多 60 個字", "3 uid 帳號要用小寫英文開頭，只能有小寫英文、數字和 . _ -，例如 zh.xu",
		"41 uid 和第 40 行的帳號一樣",
		"6 sn 姓不能空白", "6 org 新增使用者要組織管理員才能做，而且只能加到自己管的組織",
		"7 org 選一個組織",
		"8 services 只有系統管理員能改 Harbor 管理員",
		"9 services LDAP 裡沒有 nope 這個服務",
		"10 uid 這個帳號已經有人用了，換一個。他不在總部的名單裡。可以用 t"+strconv.Itoa(1+number),
		"11 uid 這個帳號的 email 已經有人用了："+named2(other)+"。可以用 m"+strconv.Itoa(1+last))

	if _, err := l.as("mgr.mei").CreateMany(list); !Is(err, BadInput) || !strings.HasPrefix(err.Error(), "第 2 行：") {
		t.Errorf("得到 %v", err)
	}
	many, _ := l.newLines(MostAtOnce + 1)
	if _, err := l.as("admin.wang").CreateMany(many); !Is(err, BadInput) || !strings.Contains(err.Error(), "一次最多 200 位，檔案裡有 201 位") {
		t.Errorf("得到 %v", err)
	}
	if _, err := l.as("desk.lee").CreateMany(many[:1]); err == nil {
		t.Error("helpdesk 不能新增使用者")
	}
	// 和單獨新增用同一套檢查
	for _, n := range list[:2] {
		_, one := l.as("mgr.mei").Create(n.NewPerson)
		if !slices.ContainsFunc(got, func(w LineError) bool { return w.Line == n.Line && w.Text == one.Error() }) {
			t.Errorf("單獨新增說 %v", one)
		}
	}
}

func TestCreateManySameName(t *testing.T) {
	l := newLab(t)
	list, uids := l.newLines(3, "mantis")
	list[0].SN, list[0].GivenName = "王", "小明" // 已經有一位
	list[2].GivenName = list[1].GivenName
	plan, err := l.as("admin.wang").CreateMany(list)
	l.ok(err)
	l.same("提醒", plan.Warn, "這幾位同名，先確認不是同一個人：王小明 ("+uids[0]+") 和 ming.wang；多"+uids[1]+" ("+uids[2]+") 和 "+uids[1])
}

// 帳號以前是別人的：和單獨新增一樣要說，一次新增很多人的時候更不會一個一個去查。
func TestCreateManyUsedBefore(t *testing.T) {
	l := newLab(t)
	wang, uid := l.as("admin.wang"), l.person("hq", "mantis")
	l.run(wang.Disable(uid))
	l.remove(wang, uid)
	list, uids := l.newLines(2, "mantis")
	list[1].UID = uid
	plan, err := wang.CreateMany(list)
	l.ok(err)
	if got := strings.Join(plan.Warn, "\n"); !strings.Contains(got, " ("+uid+")：這個帳號或 email 以前是") || strings.Contains(got, uids[0]) {
		t.Errorf("提醒是 %q", plan.Warn)
	}
}

// 一個沒建成不影響別人：每一個都試過了。
func TestCreateManyOneFails(t *testing.T) {
	l := newLab(t)
	list, uids := l.newLines(3, "mantis")
	c := *l.cfg
	c.Account.UIDNumber.Min, c.Account.UIDNumber.Max = 70000, 70000 // 只剩一個編號
	plan, err := l.asVia("admin.wang", &c).CreateMany(list)
	l.ok(err)
	r := plan.Run()
	if r.Title != "1 個人做好了，2 個人沒有" || len(r.Made) != 1 || r.Made[0].UID != uids[0] {
		t.Fatalf("得到 %s %+v", r.Title, r.Made)
	}
	for i, want := range []string{uids[1], uids[2]} {
		if s := r.Steps[i]; s.State != Failed || s.Who() != want || !strings.Contains(s.Note, "編號用完了") {
			t.Errorf("得到 %+v", s)
		}
	}
}

// 中間斷線：建好的那位有連結，建到一半的說要去哪裡接著做，後面的沒有動。
func TestCreateManyCut(t *testing.T) {
	l := newLab(t)
	proxy, far := l.through("admin.wang")
	first, _ := l.newLines(1, "mantis")
	plan, err := far.CreateMany(first)
	l.ok(err)
	proxy.CutAt(0, false)
	l.run(plan, nil)
	all := proxy.Count()

	list, uids := l.newLines(3, "mantis")
	plan, err = far.CreateMany(list)
	l.ok(err)
	proxy.CutAt(all+4, false) // 第一位做完，第二位剛建好帳號
	r := plan.Run()
	if !directory.Is(r.Err, directory.Unreachable) || len(r.Made) == 0 || r.Made[0].UID != uids[0] || !r.Made[0].Report.OK() {
		t.Fatalf("得到 %s %v %+v", r.Title, r.Err, r.Made)
	}
	if ok, _ := l.can(uids[0], l.open(r.Made[0].Report).Password); !ok {
		t.Error("建好的那位，連結要能用")
	}
	if r.Title != "1 個人做好了，2 個人沒有" || r.Steps[0].State != Failed || r.Steps[1].State != Todo || r.Steps[2].State != Done {
		t.Errorf("得到 %s %+v", r.Title, r.Steps)
	}
	if len(r.Made) != 2 || r.Made[1].UID != uids[1] || r.Made[1].Report.OK() || !strings.Contains(r.Steps[0].Note, "只建了一半") || !strings.Contains(r.Steps[0].Note, "按「把帳號建完」") {
		t.Errorf("建到一半的那位要說怎麼辦：%+v", r.Steps[0])
	}
	if e, err := l.root.Search(base, directory.Sub, "(uid="+uids[2]+")", "uid"); err != nil || len(e) != 0 {
		t.Errorf("第三位不該建出來：%v", err)
	}
	// 接得下去
	l.run(l.as("admin.wang").Continue(uids[1]))
}
