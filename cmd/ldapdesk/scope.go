package main

import (
	"cmp"
	"flag"
	"fmt"
	"slices"
	"strings"

	"ldapdesk/internal/config"
	"ldapdesk/internal/desk"
	"ldapdesk/internal/dn"
	"ldapdesk/internal/lang"
	"ldapdesk/internal/scope"
	"ldapdesk/internal/tui"
)

// serviceList 是每一個服務帳號一行：最近用過、看得到什麼。
func (a *app) serviceList(s *session) (int, error) {
	list, err := s.desk.ServiceAccounts()
	if err != nil {
		return exitError, err
	}
	name, used := 0, 0
	for _, x := range list {
		name, used = max(name, tui.Width(x.Label())), max(used, tui.Width(x.UsedAt))
	}
	for _, x := range list {
		words := x.Words
		if x.Off {
			words = a.t("已停用。%s", "Disabled. %s", words)
		}
		a.print(tui.Fit(x.Label(), name) + "  " + tui.Fit(x.UsedAt, used) + "  " + words)
	}
	if len(list) == 0 {
		a.tell(a.t("沒有服務帳號", "No service accounts"))
	} else if list[0].LogNote != "" {
		a.tell(list[0].LogNote)
	}
	return exitOK, nil
}

// scopeFlags 是 service scope 改的東西。沒有給的那幾個不會動，還沒限制過的照建議的。
type scopeFlags struct {
	who, see, change string
	unlimited        bool
}

func (a *app) scopeFlags() *scopeFlags {
	f := &scopeFlags{}
	a.fs.StringVar(&f.who, "who", "", "")
	a.fs.StringVar(&f.see, "see", "", "")
	a.fs.StringVar(&f.change, "change", "", "")
	a.fs.BoolVar(&f.unlimited, "unlimited", false, "")
	return f
}

// serviceScope 沒有給參數就是看，有給就是改。
func (a *app) serviceScope(s *session, name string, f *scopeFlags) (int, error) {
	p, err := s.desk.ServicePage(name)
	if err != nil {
		return exitError, err
	}
	who, see, change := a.given("who"), a.given("see"), a.given("change")
	switch {
	case f.unlimited && (who || see || change):
		return exitError, errUsage{lang.Err("--unlimited 不可與 --who、--see、--change 併用", "--unlimited can't be used with --who, --see, or --change")}
	case !f.unlimited && !who && !see && !change:
		a.showScope(s.cfg, p)
		return exitOK, nil
	}
	var want scope.Scope
	if !f.unlimited {
		want = p.Suggested // 還沒限制過的，沒給的那幾個照建議的
		want.Limited = true
		if who {
			want.Within, want.Everyone = within(s.cfg, f.who), f.who == "all"
		}
		if see {
			want.See = listOf(f.see)
		}
		if change {
			want.Change = listOf(f.change)
		}
	}
	build := func() (*desk.Plan, error) { return s.desk.SetScope(p.DN, want) }
	plan, err := build()
	if err != nil {
		return exitError, err
	}
	exit, err := a.perform(s.cfg, plan, build)
	if exit == exitOK {
		a.tell(a.t("還原：%s", "To undo: %s", "ldapdesk service scope "+p.Name+" "+flagsOf(s.cfg, p.Scope)))
	}
	return exit, err
}

// flagsOf 是要打什麼才會變成這個範圍。
func flagsOf(cfg *config.Config, s scope.Scope) string {
	if !s.Limited {
		return "--unlimited"
	}
	var who []string
	for _, x := range s.Within {
		if i := slices.IndexFunc(cfg.Orgs, func(o config.Org) bool { return dn.Key(o.OU) == x }); i >= 0 {
			who = append(who, cfg.Orgs[i].ID)
		} else {
			who = append(who, cfg.ServiceCode(x))
		}
	}
	if s.Everyone {
		who = []string{"all"}
	}
	list := func(l []string) string { return cmp.Or(strings.Join(l, ","), "none") }
	return "--who " + list(who) + " --see " + list(s.See) + " --change " + list(s.Change)
}

// listOf 切開用逗號分的代號。none 是一個都不要。
func listOf(s string) []string {
	return slices.DeleteFunc(strings.FieldsFunc(s, func(r rune) bool { return r == ',' || r == ' ' }), func(x string) bool { return x == "none" })
}

// within 把組織和服務的代號換成範圍裡寫的 DN。
func within(cfg *config.Config, who string) (out []string) {
	if who == "all" {
		return nil
	}
	for _, x := range listOf(who) {
		if o := cfg.Org(x); o != nil {
			out = append(out, dn.Key(o.OU))
		} else {
			out = append(out, dn.Key(cfg.ServiceGroupDN(x)))
		}
	}
	return out
}

func (a *app) showScope(cfg *config.Config, p *desk.ServicePage) {
	a.print(p.Label())
	a.print(a.t("可見範圍：%s（共 %d 個使用者，可見 %d 個）", "Scope: %s ("+lang.N(p.People, "%d user", "%d users")+", %d visible)", p.Words, p.People, p.Sees))
	if p.Off {
		a.print(a.t("已停用", "Disabled"))
	}
	a.print(a.t("上次使用：%s", "Last used: %s", p.UsedAt))
	if asked := p.Asked; len(asked) > 0 || p.AsksAll {
		if p.AsksAll {
			asked = append(slices.Clone(asked), a.t("有時查詢所有屬性", "sometimes all attributes"))
		}
		a.print(a.t("最近 %d 天查詢的屬性：%s", "Attributes requested in the last %d days: %s", desk.AskedDays, lang.Default.Join(asked)))
	}
	if len(p.Blind) > 0 {
		a.print(a.t("已查詢但不可見：%s", "Requested but not visible: %s", lang.Default.Join(p.Blind)))
	}
	var orgs, see, change []string
	for _, o := range cfg.Orgs {
		orgs = append(orgs, named(o.ID, o.Name))
	}
	for _, f := range p.Fields {
		if f.MaySee {
			see = append(see, named(f.ID, f.Name))
		}
		if f.MayChange {
			change = append(change, named(f.ID, f.Name))
		}
	}
	rest := a.t("未指定的維持不變", "Options you leave out stay the same")
	if !p.Scope.Limited {
		rest = a.t("未指定的採用建議值，執行前會列出", "Options you leave out use the suggested values, listed before you confirm")
	}
	join, none := lang.Default.Join, named("none", a.t("無", "nothing"))
	orgs = append([]string{named("all", a.t("所有使用者", "everyone"))}, orgs...)
	a.tell("\n" + a.t("變更時加上下列選項，多個值以逗號分隔。%s：", "To change it, add these options. Separate values with commas. %s:", rest))
	a.tell("  --who        " + a.t("%s，或服務的代號（可登入該服務的使用者）", "%s, or a service code (users who can sign in to it)", join(orgs)))
	a.tell("  --see        " + join(append(see, none)))
	a.tell("  --change     " + join(append(change, none)))
	a.tell("  --unlimited  " + a.t("不限制", "unrestricted"))
}

// named 是一個代號和它叫什麼，排在一起給人選。
func named(id, name string) string { return id + lang.Default.T(" ", " = ") + name }

// given 說有沒有給這個參數，給了空的也算。
func (a *app) given(name string) (yes bool) {
	a.fs.Visit(func(f *flag.Flag) { yes = yes || f.Name == name })
	return yes
}

// checkScopes 比每個限制了範圍的服務帳號，實際看到的和寫的一不一樣。
func (a *app) checkScopes(d *desk.Desk, ids bool) (found bool, err error) {
	problems, _, err := d.CheckScopes()
	if err != nil {
		return false, err
	}
	for _, p := range problems {
		if ids {
			a.print("service_scope " + p.Account.Name + " -")
			continue
		}
		a.print("✗ " + a.t("%s：實際可見的資料與可見範圍不符", "%s: what it can see doesn't match its scope", p.Account.Label()))
		for _, l := range tui.Wrap(tui.Clean(lang.Default.Err(p.Err)), a.width()-2) {
			fmt.Fprintln(a.out, "  "+l)
		}
	}
	return len(problems) > 0, nil
}
