package desk

import (
	"cmp"
	"fmt"
	"slices"
	"testing"
	"time"

	"ldapdesk/internal/directory"
	"ldapdesk/internal/labtest"
	"ldapdesk/internal/secret"
)

// TestCutAnywhere 在流程的每一個 LDAP 請求各斷線一次，再重新登入接著做，最後都要是做完的樣子。
// 斷線有兩種：請求沒送到，和 server 做了但是回應沒回來。
func TestCutAnywhere(t *testing.T) {
	labtest.Need(t)
	type flow struct {
		name   string
		who    string                                   // 誰做的，空的是 mgr.mei
		setup  func(l *lab) string                      // 準備一個人，回傳帳號
		start  func(d *Desk, uid string) (*Plan, error) // 會被斷線的動作
		resume func(l *lab, d *Desk, uid string)        // 重新登入之後接著做
		check  func(l *lab, uid string)
	}
	services := []string{"mantis", "vpn"}
	isWhole := func(l *lab, uid string) {
		l.t.Helper()
		s, p := l.look(uid)
		if p.Mark != nil || p.SambaOff() || !p.PwdEnd.IsZero() || !p.PwdReset || !slices.Equal(s.ServicesOf(p), services) {
			l.t.Errorf("沒有做完：標記 %+v，服務 %v，%+v", p.Mark, s.ServicesOf(p), p)
		}
		for _, code := range services {
			if !p.InMemberOf(l.cfg.ServiceGroupDN(code)) {
				l.t.Errorf("%s 沒有生效", code)
			}
		}
		if ok, _ := l.can(uid, labtest.People); ok {
			l.t.Error("舊密碼還能登入")
		}
	}
	// 建到一半的人會有標記，按「完成建立」；連標記都拿掉了就只差連結，重新產生一個
	finishUp := func(l *lab, d *Desk, uid string) {
		l.t.Helper()
		_, p := l.look(uid)
		plan, err := d.NewLink(uid)
		if p.Mark != nil {
			plan, err = d.Continue(uid)
		}
		c := l.open(l.run(plan, err))
		if ok, must := l.can(uid, c.Password); !ok || !must {
			l.t.Errorf("最後的連結不能用：%v %v", ok, must)
		}
	}
	flows := []flow{
		{
			name: "新增",
			setup: func(l *lab) string {
				uid := fmt.Sprintf("c%04d", serial.Add(1))
				l.t.Cleanup(func() { l.wipe(uid) })
				return uid
			},
			start: func(d *Desk, uid string) (*Plan, error) {
				return d.Create(NewPerson{Org: "hq", SN: "測", GivenName: uid, UID: uid, Services: services})
			},
			resume: func(l *lab, d *Desk, uid string) {
				if e, err := l.root.Search(base, directory.Sub, "(uid="+uid+")", "uid"); err == nil && len(e) == 0 {
					l.run(d.Create(NewPerson{Org: "hq", SN: "測", GivenName: uid, UID: uid, Services: services}))
					return
				}
				finishUp(l, d, uid)
			},
			check: isWhole,
		},
		{
			name: "停用",
			setup: func(l *lab) string {
				uid := l.person("hq", services...)
				_, p := l.look(uid)
				l.ok(l.root.Modify(p.DN, directory.Add("sshPublicKey", "ssh-ed25519 AAAA x")))
				return uid
			},
			start: func(d *Desk, uid string) (*Plan, error) { return d.Disable(uid) },
			resume: func(l *lab, d *Desk, uid string) {
				plan, err := d.Disable(uid)
				if Is(err, NotNow) { // 其實都做完了，只是回應沒回來
					return
				}
				l.run(plan, err)
			},
			check: func(l *lab, uid string) {
				s, p := l.look(uid)
				if !p.PasswordOff(time.Now()) || !p.SambaOff() || len(p.SSHKeys) != 1 || len(s.ServicesOf(p)) != 0 || p.Mark == nil || !slices.Equal(p.Mark.Groups, services) {
					l.t.Errorf("沒有停用乾淨，或忘了原本的服務：%+v %v", p, p.Mark)
				}
			},
		},
		{
			name: "停用，一起刪掉 SSH 金鑰",
			setup: func(l *lab) string {
				uid := l.person("hq", services...)
				_, p := l.look(uid)
				l.ok(l.root.Modify(p.DN, directory.Add("sshPublicKey", "ssh-ed25519 AAAA x")))
				return uid
			},
			start: func(d *Desk, uid string) (*Plan, error) { return tick(d.Disable(uid)) },
			resume: func(l *lab, d *Desk, uid string) {
				plan, err := tick(d.Disable(uid))
				if Is(err, NotNow) { // 其實都做完了，只是回應沒回來
					return
				}
				l.run(plan, err)
			},
			check: func(l *lab, uid string) {
				s, p := l.look(uid)
				if !p.PasswordOff(time.Now()) || !p.SambaOff() || len(p.SSHKeys) != 0 || len(s.ServicesOf(p)) != 0 || p.Mark == nil || !slices.Equal(p.Mark.Groups, services) {
					l.t.Errorf("沒有停用乾淨，或忘了原本的服務：%+v %v", p, p.Mark)
				}
			},
		},
		{
			name: "恢復",
			setup: func(l *lab) string {
				uid := l.person("hq", services...)
				l.run(l.as("mgr.mei").Disable(uid))
				return uid
			},
			start: func(d *Desk, uid string) (*Plan, error) { return d.Restore(uid) },
			resume: func(l *lab, d *Desk, uid string) {
				if _, p := l.look(uid); off(p, time.Now()) {
					l.run(d.Restore(uid))
					return
				}
				finishUp(l, d, uid)
			},
			check: isWhole,
		},
		{
			name:  "改服務",
			setup: func(l *lab) string { return l.person("hq", "gitlab", "mantis") },
			start: func(d *Desk, uid string) (*Plan, error) {
				return d.SetServices(uid, []string{"vpn"}, []string{"gitlab"})
			},
			resume: func(l *lab, d *Desk, uid string) {
				plan, err := d.SetServices(uid, []string{"vpn"}, []string{"gitlab"})
				if Is(err, NotNow) {
					return
				}
				l.run(plan, err)
			},
			check: func(l *lab, uid string) {
				if s, p := l.look(uid); !slices.Equal(s.ServicesOf(p), services) || !p.InMemberOf(l.cfg.ServiceGroupDN("vpn")) || p.InMemberOf(l.cfg.ServiceGroupDN("gitlab")) {
					l.t.Errorf("服務 = %v", s.ServicesOf(p))
				}
			},
		},
		{
			name: "刪除",
			who:  "admin.wang",
			setup: func(l *lab) string {
				uid := l.person("hq", services...)
				l.run(l.as("mgr.mei").Disable(uid))
				l.ok(l.root.Modify(l.cfg.Access.Protected, directory.Add("uniqueMember", l.cfg.PersonDN(l.cfg.Org("hq"), uid))))
				return uid
			},
			start: func(d *Desk, uid string) (*Plan, error) {
				p, err := d.Delete(uid)
				if err == nil {
					err = p.Typed(uid)
				}
				return p, err
			},
			resume: func(l *lab, d *Desk, uid string) {
				if l.trace(uid) != "" {
					l.remove(d, uid)
				}
			},
			check: func(l *lab, uid string) {
				l.gone(uid)
				if list, err := l.store.DeletedPeople(); err != nil || len(list) != 1 || len(list[0].Groups) != 3 {
					l.t.Errorf("記下的是 %+v %v", list, err)
				}
			},
		},
	}
	for _, f := range flows {
		f.who = cmp.Or(f.who, "mgr.mei")
		t.Run(f.name, func(t *testing.T) {
			// 先不斷線跑一次，數有幾個請求
			first, total := 0, 0
			t.Run("數一數", func(t *testing.T) {
				l := newLabNow(t)
				proxy, d := l.through(f.who)
				plan, err := f.start(d, f.setup(l))
				l.ok(err)
				proxy.CutAt(0, false)
				l.run(plan, nil)
				first, total = proxy.FirstWrite(), proxy.Count()
			})
			t.Run("斷", func(t *testing.T) {
				if first < 5 || total <= first {
					t.Fatalf("第 %d 個開始寫，總共 %d 個，數錯了", first, total)
				}
				for i := first - 1; i <= total; i++ { // 開始寫之前都只有讀，在哪裡斷都一樣，測一個就好
					for _, answered := range []bool{false, true} {
						t.Run(fmt.Sprintf("第%d個,有做=%v", i, answered), func(t *testing.T) {
							l := newLab(t)
							uid := f.setup(l)
							proxy, d := l.through(f.who)
							plan, err := f.start(d, uid)
							l.ok(err)
							before := l.trace(uid)
							proxy.CutAt(i, answered)
							r := plan.Run()
							if same := l.trace(uid) == before; r.Nothing && !same {
								t.Errorf("明明改了，卻說「%s」：%+v", r.Title, r.Steps)
							}
							if r.OK() || !directory.Is(r.Err, directory.Unreachable) || r.Link != (secret.String{}) {
								t.Errorf("斷線了要說：%+v", r)
							}
							again := l.as(f.who)
							f.resume(l, again, uid)
							f.check(l, uid)
						})
					}
				}
			})
		})
	}
}

// trace 是這個人的資料和群組現在的樣子，有改過就會不一樣。
func (l *lab) trace(uid string) string {
	l.t.Helper()
	e, err := l.root.Search(base, directory.Sub, "(uid="+uid+")", "entryCSN", "memberOf")
	l.ok(err)
	if len(e) == 0 {
		return ""
	}
	return fmt.Sprint(e[0].Get("entryCSN"), e[0].All("memberOf"))
}

// through 透過會斷線的代理登入。
func (l *lab) through(user string) (*labtest.Proxy, *Desk) {
	l.t.Helper()
	proxy := labtest.NewProxy(l.t, l.cfg.LDAP.URL)
	c := *l.cfg
	c.LDAP.URL = proxy.URL
	return proxy, l.asVia(user, &c)
}
