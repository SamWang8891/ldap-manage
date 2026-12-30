package host

import (
	"fmt"
	"slices"
	"strings"
	"time"

	"ldapdesk/internal/desk"
	"ldapdesk/internal/labtest"
	"ldapdesk/internal/scope"
	"ldapdesk/internal/secret"
)

// onlySSH 讓主機把「能不能登入主機」當成一個服務，每次登入都問 LDAP。
const onlySSH = `access_provider = ldap
ldap_access_order = filter
ldap_access_filter = (memberOf=cn=app-ssh,ou=Groups,dc=example,dc=org)`

// sssd 換主機的設定，extra 是多加的。
func (h *host) sssd(extra string) { h.Helper(); h.sh("/restart-sssd '" + extra + "'") }

// withKey、withPassword 用真的 ssh 登入主機，回傳有沒有進去。
func (h *host) withKey(uid string) bool {
	_, err := h.c.Shell("ssh -o BatchMode=yes " + uid + "@localhost true")
	return err == nil
}

func (h *host) withPassword(uid, pw string) bool {
	_, err := h.c.Shell("sshpass -p '" + pw + "' ssh -o PubkeyAuthentication=no -o NumberOfPasswordPrompts=1 " + uid + "@localhost true")
	return err == nil
}

// sudo 是他在已經開著的連線裡用 sudo。
func (h *host) sudo(uid, pw string) bool {
	out, _ := h.c.Shell("echo '" + pw + "' | runuser -u " + uid + " -- sudo -k -S -p '' id -un")
	return strings.Contains(out, "root")
}

// sssd 會記得它查過的人，所以剛加的 key 還不能用，剛刪的還能用。
func keyRemembered(h *host) {
	h.sssd("")
	uid := h.person()
	want(h, "還沒加 key", h.withKey(uid), false)
	h.addKey(uid, first)
	want(h, "試過之後才加 key，主機還不知道", h.withKey(uid), false)
	want(h, "用密碼登入一次", h.withPassword(uid, first), true)
	want(h, "主機重新查過他，key 就能用", h.withKey(uid), true)

	h.do(h.as("mgr.mei").Disable(uid))
	want(h, "停用之後，密碼", h.withPassword(uid, first), false)
	want(h, "停用之後，主機記得的 key", h.withKey(uid), true)
	h.sh("sss_cache -E")
	want(h, "清掉主機記得的之後，key", h.withKey(uid), false)

	uid = h.person()
	h.addKey(uid, first)
	want(h, "主機沒查過的人，剛加的 key", h.withKey(uid), true)
	h.delKey(uid, first)
	want(h, "自己刪掉之後，主機記得的 key", h.withKey(uid), true)
}

// 主機登入當成一個服務的話，給、收回、停用都是下一次登入就算數。本機的帳號不受影響。
func hostService(h *host) {
	labtest.Shell(h, `printf 'dn: cn=app-ssh,'$G'\nobjectClass: groupOfUniqueNames\ncn: app-ssh\nuniqueMember: cn=admin,'$B'\n' | ldapadd $ADM`)
	h.sssd(onlySSH)
	mei, uid := h.as("mgr.mei"), h.person()
	h.addKey(uid, first)
	want(h, "沒有這個服務", h.withKey(uid), false)
	v, err := h.board().View(uid)
	h.ok(err)
	if len(v.Problems) == 0 || v.Problems[0].Title != "登入 ssh 失敗，沒有權限" {
		h.Errorf("主機不讓他進，ldapdesk 說 %+v", v.Problems)
	}

	h.do(mei.SetServices(uid, []string{"ssh"}, nil))
	want(h, "給了服務", h.withKey(uid), true)
	h.do(mei.SetServices(uid, nil, []string{"ssh"}))
	want(h, "收回服務，key", h.withKey(uid), false)
	want(h, "收回服務，密碼", h.withPassword(uid, first), false)
	h.do(mei.SetServices(uid, []string{"ssh"}, nil))
	want(h, "又給了", h.withKey(uid), true)
	h.do(mei.Disable(uid))
	want(h, "停用之後，主機記得的 key", h.withKey(uid), false)

	want(h, "本機的帳號", h.withPassword(local, "Local-Pass-1"), true)
}

// 只讓幾個主機群組的人登入的主機。群組搬到別的 OU 不影響登入；停用、移出群組都是下一次登入就算數。
func hostGroups(h *host) {
	const few = "access_provider = simple\nsimple_allow_groups = linux-team, t-few"
	old, here := "cn=t-few,"+h.cfg.Services.Base, h.cfg.Access.PosixGroupsBase
	in, out := h.person(), h.person()
	labtest.Shell(h, `printf 'dn: `+old+`\nobjectClass: posixGroup\ncn: t-few\ngidNumber: 40995\nmemberUid: `+in+`\n' | ldapadd $ADM`)
	for _, uid := range []string{in, out} {
		h.addKey(uid, first)
	}
	admin := h.as("admin.wang")
	h.do(admin.SetScope("unix-reader", scope.Scope{}))
	h.sssd(few)
	want(h, "在群組裡，key", h.withKey(in), true)
	want(h, "在群組裡，密碼", h.withPassword(in, first), true)
	want(h, "不在群組裡，key", h.withKey(out), false)
	want(h, "不在群組裡，密碼", h.withPassword(out, first), false)

	limited := scope.Scope{Limited: true, Everyone: true, See: []string{"unix", "groups", "hosts", "ssh"}}
	h.do(admin.SetScope("unix-reader", limited)) // 主機群組放在哪裡都算
	h.sssd(few)
	want(h, "群組不在主機群組的 OU，查人的帳號縮小之後", h.withKey(in), true)

	h.do(admin.MoveEntry(old, here))
	want(h, "群組剛搬走，主機還沒清掉記得的，key", h.withKey(in), true)
	want(h, "群組剛搬走，密碼", h.withPassword(in, first), true)
	want(h, "群組剛搬走，不在裡面的人", h.withKey(out), false)
	h.sssd(few)
	want(h, "群組搬走，主機從頭查，key", h.withKey(in), true)
	want(h, "群組搬走，主機從頭查，不在裡面的人", h.withKey(out), false)

	leave := func(what string, busy, still bool) { // 停用一個剛登入過的人
		h.Helper()
		uid := h.person()
		h.addKey(uid, first)
		h.do(admin.SetDuties(uid, []string{"group:t-few"}, nil))
		want(h, what+"，停用之前", h.withKey(uid), true)
		if busy {
			h.sh("runuser -u " + uid + " -- sleep 300 >/dev/null 2>&1 &")
		}
		h.do(admin.Disable(uid))
		time.Sleep(6 * time.Second) // sssd 的 pam_id_timeout 是 5 秒，之內不會再問 LDAP
		want(h, what+"，停用 6 秒之後的 key", h.withKey(uid), still)
		want(h, what+"，停用之後的密碼", h.withPassword(uid, first), false)
	}
	leave("沒有開著的連線", false, false)
	leave("還有連線開著", true, true)
	h.sssd(few + "\n[pam]\npam_initgroups_scheme = always")
	leave("每次都問，還有連線開著", true, false)
}

// 登入紀錄要和真的發生的一樣：誰、結果、從哪一台來、從哪一次開始鎖。
func records(h *host) {
	h.sssd("")
	uid, start := h.person(), time.Now()
	var truth []string
	try := func(pw, text string) {
		want(h, text, h.withPassword(uid, pw), text == "成功")
		truth = append(truth, text)
	}
	try(first, "成功")
	for range h.cfg.Lockout.MaxFailure {
		try("no", "密碼錯誤")
	}
	truth[len(truth)-1] += "，開始鎖"
	try(first, "已鎖定")
	h.do(h.as("mgr.mei").Unlock(uid))
	try(first, "成功")
	time.Sleep(time.Second)            // 標記只記到秒
	h.do(h.as("mgr.mei").Disable(uid)) // 之前的紀錄不能跟著變成「帳號已停用」
	try(first, "帳號已停用")

	list, err := h.board().LoginsOf(uid, desk.LoginFilter{Since: start})
	h.ok(err)
	var got []string
	for _, l := range slices.Backward(list) {
		if l.IP != h.ip { // ldapdesk 自己做的
			continue
		}
		if l.App != "unix-reader" { // 主機記得這個人的話不會再查一次，也要認得出來
			h.Errorf("「%s」記成 %s 的登入", l.Text, l.App)
		}
		text := l.Text
		if l.Locks {
			text += "，開始鎖"
		}
		got = append(got, text)
	}
	if !slices.Equal(got, truth) {
		h.Errorf("登入紀錄是 %q\n真的發生的是 %q", got, truth)
	}

	r := h.do(h.as("mgr.mei").Create(desk.NewPerson{Org: "hq", UID: "nopass", SN: "測", GivenName: "試"}))
	_, token, _ := strings.Cut(r.Link.Reveal(), "#")
	c, err := h.key.Open(secret.New(token), time.Now())
	h.ok(err)
	h.withPassword("nopass", c.Password.Reveal())
	list, err = h.board().LoginsOf("nopass", desk.LoginFilter{Limit: 1})
	h.ok(err)
	want(h, "還沒設密碼的人登入主機", list[0].Text, "密碼正確，須先變更密碼")
}

// sudo 用主機群組給。停用之後，開著的連線裡要打密碼的 sudo 也不能用。
func sudo(h *host) {
	h.sssd("")
	uid, admin := h.person(), h.as("admin.wang")
	h.do(admin.SetDuties(uid, []string{"group:sudo-access"}, nil))
	want(h, "加進 sudo-access", h.sudo(uid, first), true)
	h.do(admin.Move(uid, "branch"))
	h.sh("sss_cache -E") // 不清的話，主機還會到原本的位置找他
	want(h, "搬組織之後", h.sudo(uid, first), true)
	h.do(admin.Disable(uid))
	want(h, "停用之後", h.sudo(uid, first), false)
}

// LDAP 裡有人和主機本機的帳號同名的話，他的 key 和密碼都能進那個本機帳號，所以要有 account.reserved 和 filter_users。
func sameName(h *host) {
	mei := h.as("mgr.mei")
	same := func(uid string) desk.NewPerson {
		return desk.NewPerson{Org: "hq", UID: uid, SN: "同", GivenName: "名"}
	}
	if _, err := mei.Create(same("ubuntu")); err == nil {
		h.Error("保留的名字建得起來")
	}
	h.start(h.do(mei.Create(same(local))), first) // 沒有寫進 account.reserved 就擋不住
	h.addKey(local, first)
	for _, x := range []struct {
		conf string
		in   bool
	}{{"", true}, {"[nss]\nfilter_users = root," + local, false}} {
		h.sssd(x.conf)
		want(h, fmt.Sprintf("%q 用 LDAP 的 key 進本機帳號", x.conf), h.withKey(local), x.in)
		want(h, fmt.Sprintf("%q 用 LDAP 的密碼進本機帳號", x.conf), h.withPassword(local, first), x.in)
	}
}

// 主機查人用的帳號被鎖住的話，每個人都不能用密碼登入。README 第 9 步的密碼政策不會鎖。
func reader(h *host) {
	policy := func(change string) {
		labtest.Shell(h, `printf "dn: uid=unix-reader,$E\nchangetype: modify\n`+change+`\n" | ldapmodify $ADM`)
	}
	guess := func() {
		labtest.Shell(h, `for i in 1 2 3 4 5 6; do ldapwhoami -x -H ldap://127.0.0.1:3899 -D "uid=unix-reader,$E" -w no$i >/dev/null 2>&1 || true; done`)
	}
	uid := h.person()
	guess()
	h.sssd("")
	want(h, "有第 9 步，被猜了 6 次", h.withPassword(uid, first), true)

	policy(`delete: pwdPolicySubentry`)
	defer policy(`replace: pwdPolicySubentry\npwdPolicySubentry: cn=services,ou=Policies,$B`)
	guess()
	_, _ = h.c.Shell("pkill -x sssd; sleep 1; sssd -D --logger=files; sleep 1") // 重新連線，但是記得的人還在
	want(h, "沒有第 9 步，被猜了 6 次，主機認得的人", h.withPassword(uid, first), false)
}
