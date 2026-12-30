package diagnose

import (
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"ldapdesk/internal/config"
	"ldapdesk/internal/directory"
	"ldapdesk/internal/lang"
)

// english 把這個人換成英文的畫面。測試資料裡的中文名稱也換掉，剩下的中文就是漏翻的。
func (w *world) english() {
	c := *w.Cfg.In(lang.EN)
	c.Orgs, c.Services.List = slices.Clone(c.Orgs), slices.Clone(c.Services.List)
	for i, name := range []string{"HQ", "Branch"} {
		if i < len(c.Orgs) {
			c.Orgs[i].Name = name
		}
	}
	for i, s := range c.Services.List {
		if chinese.MatchString(s.Name) {
			c.Services.List[i].Name = "Harbor admins"
		}
		if s.Steps != "" {
			c.Services.List[i].Steps = "Update the saved password"
		}
	}
	c.Logins.KnownIPs = map[string]string{ip: "service host"}
	w.Cfg = &c
	if w.Names != nil {
		w.Names = map[string]string{"mgr.mei": "Mei Hsu", "admin.wang": "Shan Wang"}
	}
	if w.Admin != "" {
		w.Admin = "Shan Wang (admin.wang)"
	}
	if w.Unlock != "" {
		w.Unlock = "Mei Hsu (mgr.mei)"
	}
	for _, p := range w.Snap.People {
		for _, name := range []*string{&p.SN, &p.GivenName, &p.DisplayName} {
			if *name != "" {
				*name = "Ming"
			}
		}
	}
}

var (
	chinese = regexp.MustCompile(`\p{Han}|[，。、：；「」（）]`)
	broke   = regexp.MustCompile(`%!|  |\s[,.:;)]|\(\s|\.\.|, ,|[a-z]\. [a-z]|\.$`)
)

func inEnglish(t *testing.T, texts ...string) {
	t.Helper()
	for _, s := range texts {
		if bad := chinese.FindString(s) + broke.FindString(s); bad != "" {
			t.Errorf("英文的畫面有 %q：%s", bad, s)
		}
	}
}

func problemTexts(ps []Problem) (out []string) {
	for _, p := range ps {
		out = append(out, p.Title, p.Short, p.Detail)
		for _, f := range p.Facts {
			out = append(out, f.Name, f.Text)
		}
	}
	return out
}

func TestEnglishPerson(t *testing.T) {
	sets := map[string]func(w *world){"管理權限未受保護": func(w *world) { w.manager(); w.join(w.p, "app-harbor-admins") }}
	for _, r := range rules {
		sets[r.name] = r.set
	}
	for _, x := range wordCases {
		sets[x.name] = x.set
	}
	for name, set := range sets {
		t.Run(name, func(t *testing.T) {
			for _, view := range []func(w *world){func(*world) {}, (*world).notAdmin, (*world).notMine} {
				w := newWorld(t)
				view(w)
				set(w)
				w.english()
				texts := problemTexts(append(w.check(), Exposed(w.Input, w.p)...))
				for _, r := range Rows(w.Input, w.p) {
					texts = append(texts, r.Label, r.Text)
				}
				inEnglish(t, append(texts, PastExpiry(w.Input, w.p), Stored(w.Cfg, w.Snap, w.p))...)
			}
		})
	}
}

func TestEnglishServer(t *testing.T) {
	for _, r := range serverRules {
		t.Run(r.name, func(t *testing.T) {
			w := newWorld(t)
			r.set(w)
			w.english()
			for _, f := range w.server() {
				inEnglish(t, f.Title, f.Fix, f.Button)
			}
		})
	}
	w := newWorld(t)
	w.english()
	inEnglish(t, StoredCounts(ServerInput{Cfg: w.Cfg, Snap: w.Snap, Now: w.Now}))
	in := stock(w, "SSHA", directory.NotHashed, directory.UnknownKind, "ARGON2")
	inEnglish(t, StoredCounts(in))
	in.Hashes = 1
	fs := Server(in)
	for _, f := range fs {
		inEnglish(t, f.Title, f.Fix, f.Button)
	}
	if !slices.ContainsFunc(fs, func(f Finding) bool { return f.Title == "Your account can read the NT hash of 1 user" }) {
		t.Errorf("一個的時候不能用複數：%+v", fs)
	}
	in.Hashes = 0
	checked := Checked(in, nil)
	if len(checked) != 14 {
		t.Errorf("應該每一項都說，得到 %q", checked)
	}
	inEnglish(t, checked...)
}

// 語序和單位跟中文不一樣的，整句比一次。
func TestEnglishWords(t *testing.T) {
	w := newWorld(t)
	w.p.Locked = ago(7 * time.Minute)
	w.retry("gitlab", ago(39*time.Minute), 2*time.Minute)
	w.p.SSHKeys = []string{edKey + " home"}
	w.english()
	p := find(t, w.check(), Locked)
	const facts = "Cause=Repeated sign-ins with an old password|Source=GitLab, 172.20.0.1 (service host)|Frequency=Every 2 minutes|" +
		"Since=1:52 PM|Saved on=The user's computer|Unlocks automatically=2:39 PM"
	var got []string
	for _, f := range p.Facts {
		got = append(got, f.Name+"="+f.Text)
	}
	if s := strings.Join(got, "|"); s != facts {
		t.Errorf("得到 %s\n應該 %s", s, facts)
	}
	if p.Title != "Locked, will lock again after unlocking" || p.Short != "Keeps locking" ||
		p.Detail != "Update the password saved at the source, then unlock. Resetting the password won't stop the retries" {
		t.Errorf("得到 %+v", p)
	}
	rows := Rows(w.Input, w.p)
	for id, want := range map[RowID]string{RowPassword: "Changed Dec 20, 1:52 PM", RowKeys: "1 key: home", RowServices: "GitLab, Mantis"} {
		if i := slices.IndexFunc(rows, func(r Row) bool { return r.ID == id }); i < 0 || rows[i].Text != want {
			t.Errorf("%s 應該是 %q，得到 %+v", id, want, rows)
		}
	}
}

func TestEnglishSteps(t *testing.T) {
	c := func(steps string) *config.Config {
		w := newWorld(t)
		w.english()
		for i := range w.Cfg.Services.List {
			w.Cfg.Services.List[i].Steps = steps
		}
		return w.Cfg
	}
	for _, app := range []string{"", "gitlab", "grafana", "ldapdesk-portal"} {
		for _, steps := range []string{"", "Update the saved password"} {
			if got := StepsFor(c(steps), app); chinese.MatchString(got) || strings.Contains(got, "%!") {
				t.Errorf("%q 得到\n%s", app, got)
			}
		}
	}
}
