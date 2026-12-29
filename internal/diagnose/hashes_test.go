package diagnose

import (
	"slices"
	"strings"
	"testing"
	"time"

	"ldapdesk/internal/directory"
	"ldapdesk/internal/loginlog"
)

// stored 記下 w.p 的密碼是怎麼存的，現在的密碼就是那時候的。
func (w *world) stored(kinds ...string) {
	w.Snap.KeepKinds([]directory.PasswordKind{{DN: w.p.DN, Kinds: kinds, Changed: w.p.PwdChanged}})
}

// lockedElsewhere 是別的工具把密碼鎖住了，管理帳號看過。
func (w *world) lockedElsewhere() {
	w.Snap.KeepKinds([]directory.PasswordKind{{DN: w.p.DN, Kinds: []string{"SSHA"}, Changed: w.p.PwdChanged, Locked: true}})
}

const sambaIsOff = "[DU         ]"

// 密碼已由其他工具鎖定。Samba 也停用的就是有人特地鎖的，放一邊；只鎖一半的才要處理。
func TestLockedElsewhere(t *testing.T) {
	const (
		title = "密碼和 Samba 已由其他工具鎖定"
		undo  = "請勿產生密碼連結，設定新密碼會解除鎖定。完成停用後，日後可直接恢復帳號"
	)
	for _, x := range []struct {
		name          string
		set           func(w *world)
		id            ID
		title, short  string
		facts, detail string
		fixes         []Fix
		attention     bool
		samba         string // 檢查表的 Samba 那一列。密碼那一列都要寫已鎖定
	}{
		{"密碼和 Samba 都鎖了", func(w *world) { w.p.SambaFlags = sambaIsOff; w.lockedElsewhere() }, LockedElsewhere,
			title, "外部鎖定", "", undo, []Fix{FinishDisable}, false, "已停用"},
		{"server 記成要先改密碼，也一樣", func(w *world) {
			w.p.SambaFlags = sambaIsOff
			w.setByOther(time.Hour, "", "cn=admin")
			w.lockedElsewhere()
		}, LockedElsewhere, title, "外部鎖定", "", undo, []Fix{FinishDisable}, false, "已停用"},
		{"SSH key 還在，要說", func(w *world) {
			w.p.SambaFlags, w.p.SSHKeys = sambaIsOff, []string{edKey}
			w.lockedElsewhere()
		}, LockedElsewhere, title, "外部鎖定",
			"SSH 金鑰：未移除，可能仍可登入主機", undo, []Fix{FinishDisable}, false, "已停用"},
		{"沒有 Samba 屬性", func(w *world) { w.noSamba(); w.lockedElsewhere() }, LockedElsewhere,
			"密碼已由其他工具鎖定", "外部鎖定", "", undo, []Fix{FinishDisable}, false, ""},
		{"只鎖了密碼", (*world).lockedElsewhere, HalfDisabled,
			"密碼已鎖定，Samba 未停用", "Samba 未停用",
			"密碼：已由其他工具鎖定 | Samba：仍可登入", "不再使用請完成停用；仍需使用請產生密碼連結，設定新密碼後會解除鎖定",
			[]Fix{FinishDisable, NewLink}, true, "仍可登入"},
	} {
		t.Run(x.name, func(t *testing.T) {
			w := newWorld(t)
			w.saw(loginlog.Denied, "gitlab", ago(time.Minute)) // 鎖住的人登入失敗，和打錯密碼長得一樣，不能當成別的問題
			x.set(w)
			ps := w.check()
			if len(ps) != 1 || ps[0].ID != x.id || ps[0].Title != x.title || ps[0].Short != x.short || ps[0].Detail != x.detail || facts(ps[0]) != x.facts ||
				!slices.Equal(ps[0].Fixes, x.fixes) || ps[0].NeedsAttention() != x.attention {
				t.Errorf("得到 %+v", ps)
			}
			row := func(id RowID) string {
				rows := Rows(w.Input, w.p)
				if i := slices.IndexFunc(rows, func(r Row) bool { return r.ID == id }); i >= 0 {
					return rows[i].Text
				}
				return ""
			}
			if a, b := row(RowPassword), row(RowSamba); a != "已由其他工具鎖定" || b != x.samba {
				t.Errorf("檢查表寫 %q 和 %q", a, b)
			}
			if bad := broken(w); bad != "" {
				t.Error(bad)
			}
		})
	}
}

// 看過密碼沒有鎖，才能說沒有停用。沒看過的要說無法確認。
func TestOnlySambaOff(t *testing.T) {
	for _, x := range []struct {
		name string
		set  func(w *world)
		want string
	}{
		{"看過，沒有鎖", func(w *world) { w.stored("SSHA") }, "未停用，停用可能未完成"},
		{"看過，沒有鎖，密碼是別人設的", func(w *world) { w.setByOther(time.Hour, "", "cn=admin"); w.stored("SSHA") }, "未停用，停用可能未完成"},
		{"沒看過", func(w *world) {}, "未停用，無法確認是否由其他工具鎖定。以 admin 登入一次即可檢查"},
		{"看過之後改過密碼", func(w *world) { w.stored("SSHA"); w.p.PwdChanged = ago(time.Hour) }, "未停用，無法確認是否由其他工具鎖定。以 admin 登入一次即可檢查"},
	} {
		w := newWorld(t)
		w.p.SambaFlags = sambaIsOff
		x.set(w)
		if p := find(t, w.check(), HalfDisabled); p.Title != "Samba 已停用" || !p.NeedsAttention() || p.Facts[0] != (Fact{"密碼", x.want}) {
			t.Errorf("%s：得到 %+v", x.name, p)
		}
	}
}

func TestPasswordPlain(t *testing.T) {
	const link = "產生密碼連結，讓使用者設定新密碼"
	for _, x := range []struct {
		name   string
		set    func(w *world)
		detail string // 空的是沒有這個問題
		fixes  []Fix
	}{
		{"沒有加密", func(w *world) { w.stored(directory.NotHashed) }, link, []Fix{NewLink}},
		{"好幾個密碼，其中一個沒有加密", func(w *world) { w.stored("ARGON2", directory.NotHashed) }, link, []Fix{NewLink}},
		{"是登入的人自己", func(w *world) { w.stored(directory.NotHashed); w.Me = w.p.UID }, "到自助網站變更密碼", nil},
		{"有加密", func(w *world) { w.stored("ARGON2") }, "", nil},
		{"弱的不算", func(w *world) { w.stored("MD5") }, "", nil},
		{"看過之後改過密碼", func(w *world) { w.stored(directory.NotHashed); w.p.PwdChanged = ago(time.Hour) }, "", nil},
		{"登入的人不能看", func(w *world) {}, "", nil},
		{"停用的人，恢復的時候一定會換密碼", func(w *world) { w.disable(); w.stored(directory.NotHashed) }, "", nil},
	} {
		w := newWorld(t)
		x.set(w)
		ps := w.check()
		if x.detail == "" {
			if slices.Contains(ids(ps), PasswordPlain) {
				t.Errorf("%s：不該有這個問題", x.name)
			}
			continue
		}
		p := find(t, ps, PasswordPlain)
		if p.Title != "密碼以明文儲存" || p.Detail != x.detail || facts(p) != "影響：可讀取 LDAP 資料庫或備份的人都能看到密碼。base64 只是編碼，不是加密" || !slices.Equal(p.Fixes, x.fixes) || !p.NeedsAttention() {
			t.Errorf("%s：得到 %+v", x.name, p)
		}
		if bad := broken(w); bad != "" {
			t.Errorf("%s：%s", x.name, bad)
		}
	}
}

func TestStored(t *testing.T) {
	w := newWorld(t)
	want := func(name, want string) {
		t.Helper()
		if got := Stored(w.Cfg, w.Snap, w.p); got != want {
			t.Errorf("%s：得到 %q，要 %q", name, got, want)
		}
	}
	want("登入的人不能看，或還沒檢查過", "")
	w.stored("ARGON2")
	want("檢查過", "ARGON2")
	w.stored("ARGON2", "MD5")
	want("有兩個密碼", "ARGON2、MD5")
	w.stored(directory.NotHashed, directory.UnknownKind)
	want("不是 hash 的也要有名字", "明文、未知格式")
	w.p.PwdChanged = ago(time.Minute)
	want("之後改過密碼", "變更後未檢查")
	w.Snap.KeepKinds([]directory.PasswordKind{{DN: "uid=else," + hq, Kinds: []string{"SSHA"}}})
	want("檢查過之後才建的人", "未檢查")
	w.p.PwdChanged = time.Time{}
	want("還沒有密碼", "")
}

// stock 是有很多帳號的 LDAP，每個人的密碼都是照順序晚一分鐘改的。
func stock(w *world, kinds ...string) ServerInput {
	var list []directory.PasswordKind
	for i, k := range kinds {
		p := w.p
		if i > 0 {
			p = w.person("p"+string(rune('a'+i)), hq)
		}
		p.PwdChanged = ago(time.Duration(len(kinds)-i) * time.Minute)
		list = append(list, directory.PasswordKind{DN: p.DN, Kinds: strings.Split(k, "+"), Changed: p.PwdChanged})
	}
	w.Snap.KeepKinds(list)
	return ServerInput{Cfg: w.Cfg, Snap: w.Snap, LogAt: w.LogAt, Now: w.Now}
}

func TestStoredCounts(t *testing.T) {
	for _, x := range []struct {
		name  string
		kinds []string
		set   func(w *world)
		want  string
	}{
		{"都一樣", []string{"ARGON2", "ARGON2"}, nil, "密碼雜湊：ARGON2 2"},
		{"多的在前，弱的會換掉", []string{"SSHA", "MD5", "ARGON2", "ARGON2"}, nil, "密碼雜湊：ARGON2 2、MD5 1、SSHA 1。強度不足：MD5，下次變更密碼時會更換"},
		{"最近一次改的也是弱的，不能說會換掉", []string{"ARGON2", "MD5"}, nil, "密碼雜湊：ARGON2 1、MD5 1。強度不足：MD5"},
		{"最近一次改的沒有加密，也不能說", []string{"SHA", directory.NotHashed}, nil, "密碼雜湊：SHA 1、明文 1。強度不足：SHA"},
		{"一個人有兩個密碼，都算", []string{"CRYPT (DES)+ARGON2", "ARGON2"}, nil, "密碼雜湊：ARGON2 2、CRYPT (DES) 1。強度不足：CRYPT (DES)，下次變更密碼時會更換"},
		{"改過密碼的還沒檢查", []string{"ARGON2", "ARGON2"}, func(w *world) { w.p.PwdChanged = ago(time.Second) }, "密碼雜湊：ARGON2 1。1 個變更後未檢查"},
		{"停用的不算", []string{"MD5", "ARGON2"}, func(w *world) { w.disable() }, "密碼雜湊：ARGON2 1"},
	} {
		w := newWorld(t)
		in := stock(w, x.kinds...)
		if x.set != nil {
			x.set(w)
		}
		if got := StoredCounts(in); got != x.want {
			t.Errorf("%s：\n得到 %s\n要   %s", x.name, got, x.want)
		} else if bad := clumsy(got, true); bad != "" {
			t.Errorf("%s：%s\n%s", x.name, bad, got)
		}
	}
	w := newWorld(t)
	if got := StoredCounts(ServerInput{Cfg: w.Cfg, Snap: w.Snap, Now: w.Now}); !strings.Contains(got, "尚未檢查") || clumsy(got, true) != "" {
		t.Errorf("還沒檢查過：%s", got)
	}
}

func TestPasswordPlainOnServer(t *testing.T) {
	w := newWorld(t)
	in := stock(w, directory.NotHashed, "ARGON2")
	r := w.reader()
	kinds := func(dns ...string) {
		var list []directory.PasswordKind
		for _, d := range dns {
			k := directory.PasswordKind{DN: d, Kinds: []string{directory.NotHashed}}
			for _, p := range slices.Concat(w.Snap.People, w.Snap.Readers) {
				if p.DN == d {
					k.Changed = p.PwdChanged
				}
			}
			list = append(list, k)
		}
		w.Snap.KeepKinds(list)
	}
	one := func() Finding {
		t.Helper()
		fs := slices.DeleteFunc(Server(in), func(f Finding) bool { return f.ID != "password_plain" })
		if len(fs) != 1 || !fs[0].Urgent {
			t.Fatalf("要剛好一個，而且是現在就要處理的：%+v", fs)
		}
		if bad := clumsy(fs[0].Title+"\n"+fs[0].Fix, true); bad != "" {
			t.Errorf("%s\n%+v", bad, fs[0])
		}
		return fs[0]
	}
	if f := one(); f.Who != "ming.wang" || f.DN != w.p.DN || f.Title != "密碼以明文儲存：ming.wang" || strings.Contains(f.Fix, "服務帳號") {
		t.Errorf("一個人：%+v", f)
	}
	kinds(w.p.DN, w.Snap.Accounts[0].DN, r.DN)
	if f := one(); f.Who != "ming.wang,sssd-reader,vpn-reader" || f.DN != "" || !strings.Contains(f.Fix, "到使用者頁面產生密碼連結") ||
		!strings.Contains(f.Fix, "服務帳號 vpn-reader：執行 ldapdesk service passwd") || !strings.Contains(f.Fix, "主機使用的帳號 sssd-reader：以 ldappasswd 變更") {
		t.Errorf("人、服務帳號、主機用的帳號在同一條：%+v", f)
	}
	var many []string
	for i := range 12 {
		many = append(many, w.person("m"+string(rune('a'+i)), hq).DN)
	}
	kinds(many...)
	if f := one(); f.Title != "密碼以明文儲存：ma、mb、mc 等 12 個" || strings.Count(f.Who, ",") != 11 {
		t.Errorf("很多人：%+v", f)
	}
	if got := Checked(in, Server(in)); slices.Contains(got, "檢查過的密碼都已雜湊") {
		t.Error("有問題就不能說沒有")
	}
	in = stock(w, "ARGON2")
	if got := Checked(in, Server(in)); !slices.Contains(got, "檢查過的密碼都已雜湊") {
		t.Errorf("沒有問題要說檢查過：%q", got)
	}
}
