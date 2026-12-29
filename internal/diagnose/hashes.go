package diagnose

import (
	"cmp"
	"maps"
	"slices"
	"strings"
	"time"

	"ldapdesk/internal/config"
	"ldapdesk/internal/directory"
	"ldapdesk/internal/lang"
)

// plainWhy 是密碼沒有加密會怎樣。base64 也算明文，誰都能還原。
var plainWhy = lang.Text{ZH: "可讀取 LDAP 資料庫或備份的人都能看到密碼。base64 只是編碼，不是加密", EN: "Anyone who can read the LDAP database or a backup can see the password. Base64 is encoding, not encryption"}

// weak 是現在的電腦很快就能猜出密碼的雜湊。
var weak = []string{"MD5", "SMD5", "SHA", "CRYPT (DES)", "CRYPT (MD5)", "LANMAN", "NS-MTA-MD5"}

func isPlain(s *directory.Snapshot, entry string, changed time.Time) bool {
	k, fresh := s.KindOf(entry, changed)
	return fresh && k.Plain()
}

// Stored 是檢查表最後那一行小字：密碼的雜湊，例如「ARGON2」。
// 登入的人不能看、還沒有人檢查過、或他沒有密碼，都是空的。
func Stored(c *config.Config, s *directory.Snapshot, p *directory.Person) string {
	k, fresh := s.KindOf(p.DN, p.PwdChanged)
	switch {
	case fresh:
		var kinds []string
		for _, kind := range k.Kinds {
			kinds = append(kinds, directory.KindName(c.Lang, kind))
		}
		return c.Lang.Join(kinds)
	case !s.KindsKnown() || p.PwdChanged.IsZero():
		return ""
	case len(k.Kinds) == 0: // 檢查過之後才建的
		return c.T("未檢查", "Not checked")
	}
	return c.T("變更後未檢查", "Not checked since the last change")
}

// holder 是有密碼的帳號：人、主機用的帳號、服務帳號。停用的人不算，他的密碼已經沒有用，恢復的時候也一定會換。
type holder struct {
	dn, name string
	changed  time.Time
}

func (c *serverCheck) holders() (people, readers, accounts []holder) {
	for _, p := range c.Snap.People {
		if !p.PasswordOff(c.Now) {
			people = append(people, holder{p.DN, p.UID, p.PwdChanged})
		}
	}
	for _, p := range c.Snap.Readers {
		readers = append(readers, holder{p.DN, p.UID, p.PwdChanged})
	}
	for _, a := range c.Snap.Accounts {
		accounts = append(accounts, holder{a.DN, a.CN, a.PwdChanged})
	}
	return people, readers, accounts
}

// passwordPlain 全部寫在同一條，不然一次匯入幾十個人，別的問題就看不到了。
func (c *serverCheck) passwordPlain() {
	var where []holder
	names := func(list []holder) (out []string) {
		for _, h := range list {
			if isPlain(c.Snap, h.dn, h.changed) {
				where, out = append(where, h), append(out, h.name)
			}
		}
		return out
	}
	p, r, a := c.holders()
	people, readers, accounts := names(p), names(r), names(a)
	if len(where) == 0 {
		return
	}
	all := slices.Concat(people, readers, accounts)
	fix := []string{plainWhy.In(c.Cfg.Lang)}
	if len(people) > 0 {
		fix = append(fix, c.t("使用者：到使用者頁面產生密碼連結", "Users: create a password link on the user's page"))
	}
	if len(accounts) > 0 {
		fix = append(fix, c.t("服務帳號%s：執行 ldapdesk service passwd，再更新該服務的設定", "Service accounts (%s): run ldapdesk service passwd, then update the service's settings", c.some(accounts)))
	}
	if len(readers) > 0 {
		fix = append(fix, c.t("主機使用的帳號%s：以 ldappasswd 變更，再更新主機的設定", "Accounts used by hosts (%s): change with ldappasswd, then update the hosts", c.some(readers)))
	}
	f := Finding{ID: "password_plain", Who: strings.Join(all, ","), Urgent: true,
		Title: c.t("密碼以明文儲存：%s", "Passwords stored in plaintext: %s", c.some(all)), Fix: sentences(c.Cfg.Lang, fix...)}
	if len(where) == 1 && len(people) == 1 {
		f.DN = where[0].dn
	}
	c.add(f)
}

// some 是有哪些，太多的話只寫幾個。
func (c *serverCheck) some(names []string) string {
	if n := len(names); n > 5 {
		return c.t("%s等%d 個", "%s, and others (%d total)", c.Cfg.Lang.Join(names[:3]), n)
	}
	return c.Cfg.Lang.Join(names)
}

// StoredCounts 是系統檢查最下面那一行小字：每一種雜湊有幾個，例如「密碼雜湊：ARGON2 40、SSHA 12」。
func StoredCounts(in ServerInput) string {
	c := &serverCheck{ServerInput: in}
	if !in.Snap.KindsKnown() {
		return c.t("密碼雜湊尚未檢查。以 admin 登入一次即可檢查，只會記錄雜湊類型，不會記錄密碼", "Password hashes haven't been checked. Sign in once as admin to check them. Only hash types are recorded, never passwords")
	}
	count, unseen, newest, last := map[string]int{}, 0, []string(nil), time.Time{}
	for _, h := range slices.Concat(c.holders()) {
		k, fresh := in.Snap.KindOf(h.dn, h.changed)
		switch {
		case fresh:
		case h.changed.IsZero(): // 還沒有密碼
			continue
		default:
			unseen++
			continue
		}
		for _, kind := range k.Kinds {
			count[kind]++
		}
		if !h.changed.Before(last) {
			newest, last = k.Kinds, h.changed
		}
	}
	kinds := slices.SortedFunc(maps.Keys(count), func(a, b string) int {
		return cmp.Or(count[b]-count[a], strings.Compare(a, b))
	})
	var parts, old []string
	for _, k := range kinds {
		parts = append(parts, c.t("%s%d", "%s %d", directory.KindName(c.Cfg.Lang, k), count[k]))
		if slices.Contains(weak, k) {
			old = append(old, k)
		}
	}
	line := []string{c.t("密碼雜湊：%s", "Password hashes: %s", cmp.Or(c.Cfg.Lang.Join(parts), c.t("無", "none")))}
	if unseen > 0 {
		line = append(line, c.t("%d 個變更後未檢查", "%d not checked since the last change", unseen))
	}
	if len(old) > 0 {
		// 最近一次改的密碼就是 server 現在的格式。那也是弱的話，再改一次還是一樣，不能說會更換
		if slices.ContainsFunc(newest, func(k string) bool { return k == directory.NotHashed || slices.Contains(weak, k) }) {
			line = append(line, c.t("強度不足：%s", "Weak: %s", c.Cfg.Lang.Join(old)))
		} else {
			line = append(line, c.t("強度不足：%s，下次變更密碼時會更換", "Weak: %s. Replaced at the next password change", c.Cfg.Lang.Join(old)))
		}
	}
	return sentences(c.Cfg.Lang, line...)
}
