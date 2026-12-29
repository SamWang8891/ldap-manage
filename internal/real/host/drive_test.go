package host

import (
	"regexp"
	"strings"

	"ldapdesk/internal/desk"
	"ldapdesk/internal/directory"
	"ldapdesk/internal/dn"
	"ldapdesk/internal/labtest"
	"ldapdesk/internal/secret"
)

const (
	open     = "進得去"
	wrong    = "NT_STATUS_LOGON_FAILURE"
	disabled = "NT_STATUS_ACCOUNT_DISABLED"
)

var ntStatus = regexp.MustCompile(`NT_STATUS_\w+`)

// drive 用這組密碼連網路磁碟機，回傳他看到的結果。
func (h *host) drive(uid, pw string) string {
	h.Helper()
	out, err := h.c.Shell("smbclient //localhost/drive -U '" + uid + "%" + pw + "' -c ls")
	if err == nil {
		return open
	}
	if s := ntStatus.FindString(out); s != "" {
		return s
	}
	return out
}

// 磁碟機看的是 NT hash，要一直跟著登入密碼走。
func drivePassword(h *host) {
	mei, admin := h.as("mgr.mei"), h.as("admin.wang")
	r := h.do(mei.Create(desk.NewPerson{Org: "hq", UID: "drive", SN: "測", GivenName: "試", Services: []string{"nas"}}))
	once := h.start(r, first)
	want(h, "新的人用自己設的密碼", h.drive("drive", first), open)
	want(h, "新的人用一次性密碼", h.drive("drive", once), wrong)

	h.change("drive", first, second)
	want(h, "自己改密碼之後，舊的", h.drive("drive", first), wrong)
	want(h, "自己改密碼之後，新的", h.drive("drive", second), open)

	for _, keep := range []bool{false, true} { // 系統管理員直接設的，要不要他自己換掉都一樣
		hand := map[bool]string{false: "By-Hand-Disk-1", true: "By-Hand-Disk-2"}[keep]
		h.do(admin.SetPassword("drive", desk.NewPassword{Password: secret.New(hand), Keep: keep}))
		want(h, "直接設定密碼之後，舊的", h.drive("drive", second), wrong)
		want(h, "直接設定密碼之後，新的", h.drive("drive", hand), open)
	}

	r = h.do(mei.NewLink("drive"))
	want(h, "給了新連結，他還沒打開，舊的", h.drive("drive", second), wrong)
	h.start(r, first)
	want(h, "打開連結之後", h.drive("drive", first), open)

	h.do(mei.Disable("drive"))
	want(h, "停用之後", h.drive("drive", first), disabled)
	r = h.do(mei.Restore("drive"))
	want(h, "恢復之後，舊的", h.drive("drive", first), wrong)
	h.start(r, second)
	want(h, "恢復之後，新的", h.drive("drive", second), open)

	h.do(admin.Move("drive", "branch"))
	want(h, "搬組織之後", h.drive("drive", second), open)
}

// 有問題的帳號：磁碟機真的怎麼反應，和 ldapdesk 說的要一樣。
func driveProblems(h *host) {
	b := h.board()
	for _, x := range []struct{ uid, drive, says string }{
		{"ok", open, ""},
		{"half_disabled", open, "停用未完成。剩餘存取權：Samba、"},
		{"half_samba_only", disabled, "Samba 已停用。"},
		{"half_in_group", disabled, "停用未完成。剩餘存取權：Mantis。"},
		{"disabled", disabled, "已停用。"},
		{"samba_old", open, "Samba 密碼未同步。原因：Samba 可能仍為舊密碼。"}, // 這是他的舊密碼，現在的反而進不去
	} {
		want(h, x.uid+" 連磁碟機", h.drive(x.uid, lab), x.drive)
		v, err := b.View(x.uid)
		h.ok(err)
		says := ""
		if len(v.Problems) > 0 {
			says = v.Problems[0].Title + "。"
			for _, f := range v.Problems[0].Facts {
				says += f.Name + "：" + f.Text + "。"
			}
		}
		if x.says == "" && says != "" || !strings.HasPrefix(says, x.says) {
			h.Errorf("%s：磁碟機是 %s，ldapdesk 說「%s」", x.uid, x.drive, says)
		}
	}
}

// 「把 NAS 打開」、「補上欄位」、「請他再改一次密碼」這三個做法真的有用。
func driveOpened(h *host) {
	h.do(h.as("mgr.mei").EnableSamba("half_samba_only"))
	want(h, "把 NAS 打開之後", h.drive("half_samba_only", lab), open)

	uid := h.person("nas")
	modify := func(ldif string) {
		labtest.Shell(h, "printf 'dn: "+h.dn(uid)+`\nchangetype: modify\n`+ldif+`\n' | ldapmodify $ADM`)
	}
	modify(`replace: sambaPwdLastSet\nsambaPwdLastSet: 0`)
	want(h, "sambaPwdLastSet 是 0", h.drive(uid, first), "NT_STATUS_PASSWORD_MUST_CHANGE")
	h.change(uid, first, second)
	want(h, "再改一次密碼之後", h.drive(uid, second), open)

	modify(`delete: objectClass\nobjectClass: sambaSamAccount\n-\ndelete: sambaSID\n-\ndelete: sambaNTPassword\n-\ndelete: sambaPwdLastSet\n-\ndelete: sambaAcctFlags\n-\ndelete: sambaDomainName`)
	h.do(h.as("admin.wang").Fill(uid))
	want(h, "補上欄位，還沒改密碼", h.drive(uid, second), wrong)
	h.change(uid, second, first)
	want(h, "補上欄位，改了密碼", h.drive(uid, first), open)
}

// 磁碟機的登入不會到 LDAP：打錯不會鎖住，也看不到。反過來 LDAP 鎖住了，磁碟機照樣能用。
func driveNotLogged(h *host) {
	uid, limit := h.person("nas"), h.cfg.Lockout.MaxFailure
	for range limit + 1 {
		want(h, "打錯密碼", h.drive(uid, "no"), wrong)
	}
	list, err := h.board().LoginsOf(uid, desk.LoginFilter{OnlyFailures: true})
	h.ok(err)
	want(h, "磁碟機打錯之後，登入紀錄裡的失敗", len(list), 0)
	h.self(h.dn(uid), first) // LDAP 沒有鎖

	for range limit {
		c, err := directory.Dial(h.cfg, "ldapdesk-portal")
		h.ok(err)
		_, _ = c.Login(h.dn(uid), secret.New("no"))
		c.Close()
	}
	v, err := h.board().View(uid)
	h.ok(err)
	want(h, "LDAP 鎖住了，可以解鎖", v.May.Unlock, true)
	want(h, "LDAP 鎖住的時候連磁碟機", h.drive(uid, first), open)
}

// driveMembers：Samba 自己不會看服務的群組。它的帳號縮到只看得到能用它的人，不在裡面的就連不上了。
func driveMembers(h *host) {
	in, out := h.person("nas"), h.person("mantis")
	want(h, "看得到每個人的時候，沒有這個服務的人", h.drive(out, first), open)

	admin, group := h.as("admin.wang"), []string{dn.Key(h.cfg.ServiceGroupDN("nas"))}
	x, err := admin.ServiceAccount("nas")
	h.ok(err)
	members := x.Scope
	members.Everyone, members.Within = false, group
	r := h.do(admin.SetScope("nas", members))
	want(h, "只看得到能用它的人，沒有這個服務的人", h.drive(out, first), wrong)
	want(h, "只看得到能用它的人，有這個服務的人", h.drive(in, first), open)

	mei := h.as("mgr.mei")
	h.do(mei.SetServices(out, []string{"nas"}, nil))
	want(h, "加進來之後", h.drive(out, first), open)
	h.do(mei.SetServices(in, nil, []string{"nas"}))
	want(h, "移出去之後", h.drive(in, first), wrong)
	h.do(r.Undo())
}
