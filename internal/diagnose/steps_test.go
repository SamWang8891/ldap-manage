package diagnose

import (
	"slices"
	"strings"
	"testing"
	"time"
)

func TestStepsFor(t *testing.T) {
	const gitlab = `有程式持續用你的舊密碼登入 GitLab，可能導致帳號鎖定。請依照以下步驟處理：

Windows：打開「控制台 → 認證管理員 → Windows 認證」，刪掉 git:https://git.example.org
Mac：打開「鑰匙圈存取」，搜尋 git.example.org，刪掉
Linux：執行 printf 'protocol=https\nhost=git.example.org\n\n' | git credential reject
下次 git pull 會重新問密碼，輸入現在的密碼
還是一直被鎖的話，在放 GitLab 專案的資料夾執行 git remote -v。網址裡有密碼的話 (https://帳號:密碼@…)，執行 git remote set-url origin 加上沒有帳號密碼的網址
家目錄裡有 .netrc 的話 (Windows 是 _netrc)，刪掉 git.example.org 那一段
排程和腳本不要放密碼，改用 GitLab 的 access token

如果仍有問題，請與我聯絡。`
	if got := StepsFor(conf(t), "gitlab"); got != gitlab {
		t.Errorf("得到\n%s\n應該是\n%s", got, gitlab)
	}

	for app, want := range map[string][]string{
		"vpn":             {"登入 VPN，", "VPN 的連線設定"},
		"mantis":          {"登入 Mantis，", "瀏覽器和手機 app"},
		"grafana":         {"登入 grafana，", "瀏覽器和手機 app"},
		"ldapdesk-portal": {"登入自助網站，", "瀏覽器和手機 app"},
		"":                {"舊密碼登入，可能", "瀏覽器和手機 app"},
	} {
		got := StepsFor(conf(t), app)
		for _, s := range want {
			if !strings.Contains(got, s) {
				t.Errorf("%q 的步驟裡沒有「%s」：\n%s", app, s, got)
			}
		}
		for line := range strings.Lines(got) {
			if bad := clumsy(strings.TrimSuffix(line, "\n"), false); bad != "" {
				t.Errorf("%q 的步驟：%s\n%s", app, bad, line)
			}
		}
	}
}

// 要使用者自己做的事，要有一段可以整段傳給他的話。只說「請使用者到自助網站」的話，問的人和他都不知道那是哪裡。
func TestCopy(t *testing.T) {
	const portal = "http://localhost:8081"
	for _, x := range []struct {
		name string
		id   ID
		set  func(w *world)
		want string
	}{
		{"舊密碼重試", Retrying, func(w *world) { w.retry("vpn", ago(time.Hour), 6*time.Minute) }, StepsFor(conf(t), "vpn")},
		{"密碼是別人設的", MustChange, func(w *world) { w.setByOther(time.Hour, "", "cn=admin") },
			"你目前的密碼由他人設定，請變更為自己的密碼。\n\n請開啟 " + portal + "，以目前的密碼登入，再依畫面設定新密碼。\n\n如果無法登入，請與我聯絡。"},
		{"NAS 舊密碼", SambaOld, func(w *world) { w.join(w.p, "app-nas"); w.p.SambaPwdSet = ago(9 * day) },
			"NAS 仍在使用你的舊密碼。\n\n請開啟 " + portal + "，登入後在「變更密碼」重新設定，兩邊就會同步。\n\n如果仍無法登入，請與我聯絡。"},
		{"NAS 另外改過", SambaOld, func(w *world) { w.join(w.p, "app-nas"); w.p.SambaPwdSet = ago(time.Hour) },
			"你的 NAS 密碼和登入密碼不同步。\n\n請開啟 " + portal + "，登入後在「變更密碼」重新設定，兩邊就會同步。\n\n如果仍無法登入，請與我聯絡。"},
	} {
		w := newWorld(t)
		x.set(w)
		if got := find(t, w.check(), x.id).Copy; got != x.want {
			t.Errorf("%s 得到\n%s\n應該是\n%s", x.name, got, x.want)
		}
	}
}

// 設定檔裡標指令用的反引號，傳給他的時候不能有。
func TestStepsPlain(t *testing.T) {
	c := conf(t)
	c.Services.List = slices.Clone(c.Services.List)
	for i := range c.Services.List {
		c.Services.List[i].Steps = "執行 `git remote -v`"
	}
	if got := StepsFor(c, "gitlab"); !strings.Contains(got, "執行 git remote -v\n") {
		t.Errorf("得到\n%s", got)
	}
}

// 舊密碼存在哪裡要說對，不然他會去清不相干的東西。
func TestSaved(t *testing.T) {
	c := conf(t)
	for _, x := range []struct {
		apps []string
		want string
	}{
		{[]string{"gitlab"}, "使用者的電腦"},
		{[]string{"vpn", "gitlab"}, "使用者的電腦"},
		{[]string{"mantis"}, "使用者的瀏覽器或手機"},
		{[]string{"mantis", ""}, "使用者的瀏覽器或手機"},
		{[]string{"gitlab", "harbor", "vpn"}, "使用者的電腦（GitLab、VPN）、瀏覽器或手機"},
	} {
		if got := saved(c, x.apps...); got != x.want {
			t.Errorf("%q 得到「%s」，應該是「%s」", x.apps, got, x.want)
		}
	}
}
