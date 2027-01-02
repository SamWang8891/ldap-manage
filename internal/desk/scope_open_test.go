package desk

import (
	"slices"
	"strings"
	"testing"

	"ldapdesk/internal/labtest"
	"ldapdesk/internal/scope"
	"ldapdesk/internal/secret"
)

// 沒有限制的服務帳號真的讀得到的，要和 canRead 說的一樣：預覽和「查過但是讀不到」都是用它算的。
func TestUnlimitedReads(t *testing.T) {
	l := newLab(t)
	d := l.as("admin.wang")
	l.service("t-open", d)
	l.run(d.SetScope("t-open", scope.Scope{}))
	s, err := d.load()
	l.ok(err)
	if err := d.tryAccount(s, "cn=t-open,ou=services,"+base, servicePass, scope.Scope{}, false); err != nil {
		t.Errorf("一般的服務：%v", err)
	}
	if err := d.tryAccount(s, "cn=nas,ou=services,"+base, labtest.Services, scope.Scope{}, true); err != nil {
		t.Errorf("讀得到 NT hash 的服務：%v", err)
	}
	for attr, want := range map[string][2]bool{ // 一般的、設定檔寫了 nt_hash 的
		"uid": {true, true}, "modifyTimestamp": {true, true}, "pwdEndTime": {true, true}, "pwdReset": {false, false}, "pwdchangedtime": {false, false},
		"pwdFailureTime": {false, false}, "modifiersName": {false, false}, "sambaPwdLastSet": {false, true}, "sambaNTPassword": {false, true}, "userPassword": {false, false},
	} {
		if got := [2]bool{d.canRead(scope.Scope{}, attr, false), d.canRead(scope.Scope{}, attr, true)}; got != want {
			t.Errorf("%s：得到 %v，應該是 %v", attr, got, want)
		}
	}
}

// 改回不限制：多看得到什麼、少了什麼都要說實話。
func TestScopeBackToUnlimited(t *testing.T) {
	l := newLab(t)
	d := l.as("admin.wang")
	l.service("t-wide", d)
	s, err := d.load()
	l.ok(err)
	all := scope.Scope{Limited: true, Everyone: true, See: []string{"state", "samba", "nt"}}
	tail := func(will []string) []string { return will[1:] } // 第一行是人數
	const status = "無法再讀取密碼狀態：pwdReset、pwdChangedTime、pwdAccountLockedTime"
	got := tail(d.scopeChanges(s, all, scope.Scope{}, true))
	if want := []string{status, "新增可讀取：職稱與電話、群組、UNIX、主機群組與 sudo、SSH 金鑰", "可讀取密碼和密碼狀態以外的所有屬性，以及所有使用者的 NT hash"}; !slices.Equal(got, want) {
		t.Errorf("用 NT hash 的服務得到 %q", got)
	}
	got = d.scopeChanges(s, scope.Scope{Limited: true, Everyone: true, See: []string{"samba"}}, scope.Scope{}, true)
	if !strings.Contains(strings.Join(got, "\n"), "新增可讀取：職稱與電話、群組、UNIX、主機群組與 sudo、SSH 金鑰、NT hash") {
		t.Errorf("本來沒有勾 NT hash 的，會多看得到：%q", got)
	}
	all.See = []string{"state", "samba"}
	got = tail(d.scopeChanges(s, all, scope.Scope{}, false))
	if got[0] != status+"、sambaPwdLastSet" || slices.ContainsFunc(got, func(s string) bool { return strings.Contains(s, "NT hash") }) {
		t.Errorf("一般的服務得到 %q", got)
	}
	got = d.scopeChanges(s, scope.Scope{}, all, false)
	if !slices.Contains(got, "新增可讀取密碼狀態：pwdReset、pwdChangedTime、pwdAccountLockedTime、sambaPwdLastSet") {
		t.Errorf("限制之後反而多看得到密碼狀態：%q", got)
	}

	// 它最近真的查過密碼狀態的話，改成不限制要警告；已經不限制的，在它的頁面上要看得到「查詢但無法讀取」
	l.asked("cn=t-wide", d.o.Now(), "pwdchangedtime")
	all.See = []string{"state"}
	l.run(d.SetScope("t-wide", all))
	plan, err := d.SetScope("t-wide", scope.Scope{})
	l.ok(err)
	if !strings.Contains(strings.Join(plan.Warn, "\n"), "最近 7 天查詢過") {
		t.Errorf("提醒是 %q", plan.Warn)
	}
	l.run(plan, nil)
	page, err := d.ServicePage("t-wide")
	if err != nil || len(page.Blind) != 1 {
		t.Errorf("讀不到的是 %q %v", page.Blind, err)
	}
}

// 直接刪掉範圍那幾行也一樣要說 NT hash。
func TestUnmarkNTReader(t *testing.T) {
	l := newLab(t)
	d := l.as("admin.wang")
	for account, want := range map[string]bool{"cn=nas,ou=services," + base: true, "cn=mantis,ou=services," + base: false} {
		if got := d.unmarked(account, []string{scope.Mark}); strings.Contains(got, "NT hash") != want || !strings.Contains(got, "之後不受限制") {
			t.Errorf("%s：%s", account, got)
		}
	}
}

// 服務密碼的長度算字，不是算 byte。
func TestServicePasswordLength(t *testing.T) {
	l := newLab(t)
	d := l.as("admin.wang")
	l.service("t-short", d)
	for pw, ok := range map[string]bool{"一二三四五六": false, "一二三四五六七八九十一二三四五": false, "一二三四五六七八九十一二三四五六": true, "sixteen-letters!": true} {
		if _, err := d.AccountPassword("t-short", secret.New(pw)); (err == nil) != ok || !ok && !Is(err, BadInput) {
			t.Errorf("%d 個字得到 %v", len([]rune(pw)), err)
		}
	}
}
