package host

import (
	"slices"
	"strconv"
	"strings"
	"time"

	"ldapdesk/internal/config"
	"ldapdesk/internal/desk"
	"ldapdesk/internal/directory"
	"ldapdesk/internal/fields"
	"ldapdesk/internal/labtest"
	"ldapdesk/internal/secret"
)

// field 是在「全部欄位」改一格，回傳怎麼改回去。
func (h *host) field(d *desk.Desk, entry, key string, form ...string) (undo func()) {
	h.Helper()
	s, err := d.Sheet(entry, true, nil)
	h.ok(err)
	for _, x := range s.Sections {
		if i := slices.IndexFunc(x.Cells, func(c desk.Cell) bool { return c.Key == key }); i >= 0 {
			was := x.Cells[i]
			h.do(d.EditEntry(desk.EntryEdit{DN: entry, Cells: []desk.CellEdit{{Key: key, Seen: was.Seen, Form: form}}}))
			return func() { h.Helper(); h.field(d, entry, key, was.Form...) }
		}
	}
	h.Fatalf("沒有 %s 這一格", key)
	return nil
}

// sambaFields 看每個 Samba 欄位在只有檔案伺服器的時候有沒有用。畫面上每一格的說明照這裡的結果寫。
func sambaFields(h *host) {
	uid := h.person("nas")
	// 台北和 UTC 差八小時，下面的時間表剛好每八小時一輪，看不出時區對不對，所以換一個
	zone := *h.cfg
	zone.Web.Timezone = "Asia/Tokyo"
	h.ok(zone.Check(config.ForDesk))
	h.cfg = &zone
	d, who, domain := h.as("admin.wang"), h.dn(uid), "sambaDomainName=NAS,"+h.cfg.LDAP.Base
	root, err := directory.Dial(h.cfg, "ldapdesk-test")
	h.ok(err)
	h.Cleanup(root.Close)
	_, err = root.Login(h.cfg.LDAP.AdminDN, labtest.Admin)
	h.ok(err)
	form := func(t time.Time) string { return t.In(h.cfg.Location()).Format("2006-01-02T15:04") }
	past, future := form(time.Now().Add(-time.Hour)), form(time.Now().Add(time.Hour))
	want(h, "什麼都沒有改", h.drive(uid, first), open)

	for _, x := range []struct{ key, form, want string }{
		{"sambaAcctFlags.N", "1", "NT_STATUS_LOGON_FAILURE"}, // 對的密碼也進不去
		{"sambaAcctFlags.X", "1", open},
		{"sambaAcctFlags.L", "1", "NT_STATUS_ACCOUNT_LOCKED_OUT"},
		{"sambaPwdMustChange", past, open},
		{"sambaPwdCanChange", future, open},
		{"sambaKickoffTime", past, "NT_STATUS_ACCOUNT_EXPIRED"},
		{"sambaKickoffTime", future, open},
		{"sambaLogoffTime", past, open},
		{"sambaUserWorkstations", "OTHER", "NT_STATUS_INVALID_WORKSTATION"},
		{"sambaDomainName", "OTHER", open},
		{"sambaPrimaryGroupSID", h.cfg.Account.SambaSID + "-513", open},
		{"sambaBadPasswordCount", "50", open},
		{"sambaSID", "S-1-5-21-9-9-9-5000", "NT_STATUS_INVALID_SID"},
	} {
		undo := h.field(d, who, x.key, x.form)
		want(h, x.key+" "+x.form, h.drive(uid, first), x.want)
		if x.key == "sambaAcctFlags.N" {
			want(h, "沒有密碼", h.drive(uid, ""), "NT_STATUS_LOGON_FAILURE")
		}
		undo()
	}
	want(h, "全部改回來", h.drive(uid, first), open)

	// Samba 4.22 起讀錯時間表：第一個位元組 (星期日的前八個小時) 用在整個星期。
	// 所以這裡的表每八小時一輪，讀對讀錯都一樣，只看是不是照設定檔的時區、每一格有沒有放對。
	now := time.Now().In(h.cfg.Location())
	if now.Minute() == 59 { // 測到一半換了一個小時就不準了
		time.Sleep(time.Minute)
		now = time.Now().In(h.cfg.Location())
	}
	var like, others []string
	for day := range 7 {
		for hour := range 24 {
			if hour%8 == now.Hour()%8 {
				like = append(like, fields.Hour(day, hour))
			} else {
				others = append(others, fields.Hour(day, hour))
			}
		}
	}
	h.sh("(echo ls; sleep 12; echo ls) | smbclient //localhost/drive -U '" + uid + "%" + first + "' > /root/long.txt 2>&1 & sleep 2")
	undo := h.field(d, who, "sambaLogonHours", others...)
	want(h, "現在不行", h.drive(uid, first), "NT_STATUS_INVALID_LOGON_HOURS")
	want(h, "已經連著的不會斷", strings.TrimSpace(h.sh("sleep 13; grep -c 'blocks of size' /root/long.txt")), "2")
	undo()
	undo = h.field(d, who, "sambaLogonHours", like...)
	want(h, "現在可以", h.drive(uid, first), open)
	undo()
	undo = h.field(d, who, "sambaLogonHours", fields.Hour(0, 9)) // 東京的星期日 9 點是 UTC 的 0 點，第一格
	want(h, "Samba 還是讀錯。修好的話，「可以登入的時間」的說明要改", strings.Fields(h.sh("pdbedit -L -v " + uid + " 2>/dev/null | grep 'Logon hours'"))[3], strings.Repeat("01", 21))
	undo()

	// 停用是整個帳號的事，在他的頁面做。這裡直接改 LDAP，只看這個欄位
	h.ok(root.Modify(who, directory.Replace("sambaAcctFlags", "[DU         ]")))
	want(h, "停用", h.drive(uid, first), "NT_STATUS_ACCOUNT_DISABLED")
	h.ok(root.Modify(who, directory.Replace("sambaAcctFlags", "[U          ]")))

	// 要先換密碼的人，在 Windows 上換不了，因為 NAS 用的帳號只能讀。在自助頁換了就好
	h.field(d, who, "sambaPwdLastSet.0", "1")
	want(h, "要先換密碼", h.drive(uid, first), "NT_STATUS_PASSWORD_MUST_CHANGE")
	if out, err := h.c.Shell("printf '" + first + "\\n" + second + "\\n" + second + "\\n' | smbpasswd -s -r localhost -U " + uid); err == nil {
		h.Errorf("從 Windows 換密碼成功了，說明要改：%s", out)
	}
	h.ok(h.self(who, first).SetPassword(who, secret.New(first), secret.New(second)))
	want(h, "在自助頁換過", h.drive(uid, second), open)

	// 網域的設定。Samba 會記著，要重開才看得到新的
	restart := func() { h.Helper(); h.sh("pkill -x smbd; net cache flush; smbd -D; sleep 1") }
	h.ok(root.Modify(who, directory.Replace("sambaPwdLastSet", strconv.FormatInt(time.Now().Add(-48*time.Hour).Unix(), 10))))
	undo = h.field(d, domain, "sambaMaxPwdAge", "86400")
	restart()
	want(h, "密碼太久沒換", h.drive(uid, second), "NT_STATUS_PASSWORD_EXPIRED")
	never := h.field(d, who, "sambaAcctFlags.X", "1")
	want(h, "密碼不會過期", h.drive(uid, second), open)
	never()
	undo()

	// 鎖住是 NAS 自己記的，因為它的帳號不能寫 LDAP
	guess := func() string {
		h.Helper()
		for range 4 {
			h.drive(uid, "nope")
		}
		return h.drive(uid, second)
	}
	defer h.field(d, domain, "sambaLockoutThreshold", "2")()
	defer h.field(d, domain, "sambaLockoutDuration", "30")()
	restart()
	want(h, "沒有寫多久重新算，不會鎖", guess(), open)
	defer h.field(d, domain, "sambaLockoutObservationWindow", "30")()
	restart()
	want(h, "打錯太多次", guess(), "NT_STATUS_ACCOUNT_LOCKED_OUT")
	e, err := root.Entry(who, "sambaAcctFlags")
	h.ok(err)
	want(h, "LDAP 裡看不出來", e.Get("sambaAcctFlags"), "[U          ]")
	time.Sleep(2 * time.Second) // Samba 比的是秒
	h.field(d, who, "title", "維護")
	want(h, "改過他的欄位就解開了", h.drive(uid, second), open)
}
