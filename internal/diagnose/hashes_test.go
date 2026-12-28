package diagnose

import (
	"slices"
	"strings"
	"testing"
	"time"

	"ldapdesk/internal/directory"
)

// stored 記下 w.p 的密碼是怎麼存的，現在的密碼就是那時候的。
func (w *world) stored(kinds ...string) {
	w.Snap.KeepKinds([]directory.PasswordKind{{DN: w.p.DN, Kinds: kinds, Changed: w.p.PwdChanged}})
}

func TestPasswordPlain(t *testing.T) {
	const why = "base64 也一樣，誰都能還原。看得到 LDAP 的資料庫或備份的人，就知道"
	for _, x := range []struct {
		name   string
		set    func(w *world)
		detail string // 空的是沒有這個問題
		fixes  []Fix
	}{
		{"沒有加密", func(w *world) { w.stored(directory.NotHashed) }, why + "他的密碼。給他新的設密碼連結，他換過密碼就好。", []Fix{NewLink}},
		{"好幾個密碼，其中一個沒有加密", func(w *world) { w.stored("ARGON2", directory.NotHashed) }, why + "他的密碼。給他新的設密碼連結，他換過密碼就好。", []Fix{NewLink}},
		{"是登入的人自己", func(w *world) { w.stored(directory.NotHashed); w.Me = w.p.UID }, why + "你的密碼。到自助頁改一次密碼就好。", nil},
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
		if p.Title != "密碼沒有加密，存成看得懂的字" || p.Detail != x.detail || !slices.Equal(p.Fixes, x.fixes) || !p.NeedsAttention() {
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
		if got := Stored(w.Snap, w.p); got != want {
			t.Errorf("%s：得到 %q，要 %q", name, got, want)
		}
	}
	want("登入的人不能看，或還沒檢查過", "")
	w.stored("ARGON2")
	want("檢查過", "ARGON2")
	w.stored("ARGON2", "MD5")
	want("有兩個密碼", "ARGON2、MD5")
	w.p.PwdChanged = ago(time.Minute)
	want("之後改過密碼", "改過密碼之後還沒檢查")
	w.Snap.KeepKinds([]directory.PasswordKind{{DN: "uid=else," + hq, Kinds: []string{"SSHA"}}})
	want("檢查過之後才建的人", "還沒檢查")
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
		{"都一樣", []string{"ARGON2", "ARGON2"}, nil, "密碼的存法：ARGON2 2"},
		{"多的在前，弱的會換掉", []string{"SSHA", "MD5", "ARGON2", "ARGON2"}, nil, "密碼的存法：ARGON2 2、MD5 1、SSHA 1。MD5 比較弱，下次改密碼就會換掉"},
		{"最近一次改的也是弱的，不能說會換掉", []string{"ARGON2", "MD5"}, nil, "密碼的存法：ARGON2 1、MD5 1。MD5 比較弱"},
		{"最近一次改的沒有加密，也不能說", []string{"SHA", directory.NotHashed}, nil, "密碼的存法：SHA 1、沒有加密 1。SHA 比較弱"},
		{"一個人有兩個密碼，都算", []string{"CRYPT (DES)+ARGON2", "ARGON2"}, nil, "密碼的存法：ARGON2 2、CRYPT (DES) 1。CRYPT (DES) 比較弱，下次改密碼就會換掉"},
		{"改過密碼的還沒檢查", []string{"ARGON2", "ARGON2"}, func(w *world) { w.p.PwdChanged = ago(time.Second) }, "密碼的存法：ARGON2 1，1 個改過密碼之後還沒檢查"},
		{"停用的不算", []string{"MD5", "ARGON2"}, func(w *world) { w.disable() }, "密碼的存法：ARGON2 1"},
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
	if got := StoredCounts(ServerInput{Cfg: w.Cfg, Snap: w.Snap, Now: w.Now}); !strings.Contains(got, "還沒檢查過") || clumsy(got, true) != "" {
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
	if f := one(); f.Who != "ming.wang" || f.DN != w.p.DN || f.Title != "ming.wang 的密碼沒有加密，存成看得懂的字" || strings.Contains(f.Fix, "服務帳號") {
		t.Errorf("一個人：%+v", f)
	}
	kinds(w.p.DN, w.Snap.Accounts[0].DN, r.DN)
	if f := one(); f.Who != "ming.wang,sssd-reader,vpn-reader" || f.DN != "" || !strings.Contains(f.Fix, "到他的頁面給他新的設密碼連結") ||
		!strings.Contains(f.Fix, "服務帳號 vpn-reader：用 ldapdesk service passwd 換掉") || !strings.Contains(f.Fix, "sssd-reader 不是人的帳號") {
		t.Errorf("人、服務帳號、主機用的帳號在同一條：%+v", f)
	}
	var many []string
	for i := range 12 {
		many = append(many, w.person("m"+string(rune('a'+i)), hq).DN)
	}
	kinds(many...)
	if f := one(); f.Title != "ma、mb、mc 等 12 個帳號的密碼沒有加密，存成看得懂的字" || strings.Count(f.Who, ",") != 11 {
		t.Errorf("很多人：%+v", f)
	}
	if got := Checked(in, Server(in)); slices.Contains(got, "檢查過的密碼都有加密") {
		t.Error("有問題就不能說沒有")
	}
	in = stock(w, "ARGON2")
	if got := Checked(in, Server(in)); !slices.Contains(got, "檢查過的密碼都有加密") {
		t.Errorf("沒有問題要說檢查過：%q", got)
	}
}
