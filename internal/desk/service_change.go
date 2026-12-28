package desk

import (
	"cmp"
	"fmt"
	"slices"
	"strings"
	"time"

	"ldapdesk/internal/config"
	"ldapdesk/internal/directory"
	"ldapdesk/internal/dn"
	"ldapdesk/internal/scope"
	"ldapdesk/internal/secret"
)

// account 重新讀一次，找出這個服務帳號。
func (d *Desk) account(name, can string) (*directory.Snapshot, *ServiceAccount, error) {
	if !d.rights.Admin {
		return nil, nil, d.onlyAdmin(can)
	}
	s, err := d.load()
	if err != nil {
		return nil, nil, err
	}
	list, err := d.services(s)
	if err != nil {
		return nil, nil, err
	}
	x, err := d.pick(list, name)
	return s, x, err
}

// Label 是畫面上怎麼叫它。名稱和帳號不一樣的話兩個都寫。
func (x *ServiceAccount) Label() string {
	if x.Title == x.Name {
		return x.Name
	}
	return x.Title + " (" + x.Name + ")"
}

// target 是操作紀錄裡寫的名字，和建服務的時候一樣用代號。
func (x *ServiceAccount) target() string { return cmp.Or(x.Code, x.Name) }

// recently 是它最近還在用的話要說的，沒有是空的。
func (d *Desk) recently(x *ServiceAccount) string {
	switch {
	case !x.Used.IsZero() && d.o.Now().Sub(x.Used) < AskedDays*24*time.Hour:
		return "還在用：最近一次是 " + x.UsedAt
	case x.LogNote != "":
		return x.LogNote + "，不知道它是不是還在用"
	}
	return ""
}

// cleanScope 拿掉不能有的，補上它自己的服務。
func (d *Desk) cleanScope(s *directory.Snapshot, x *ServiceAccount, want scope.Scope) (scope.Scope, error) {
	if !want.Limited {
		return scope.Scope{}, nil
	}
	want.Own = nil
	if x.Group != "" {
		want.Own = []string{dn.Key(x.Group)}
	}
	for _, w := range want.Within {
		known := slices.Contains(x.Scope.Within, w) || s.ServiceGroup(d.cfg.ServiceCode(w)) != nil
		for _, o := range d.cfg.Orgs {
			known = known || dn.Key(o.OU) == w
		}
		if !known {
			return want, badInput("who", "沒有 "+w+" 這個組織或服務")
		}
	}
	// 改得了就讀得到，規則也是這樣，所以「看」一起勾。勾了「看」還會看到群組那些的不行，那是多給的
	for _, f := range d.cfg.Services.Scope.Fields {
		if want.CanChange(f.ID) && len(f.See) > 0 && len(f.Entries) == 0 && !want.CanSee(f.ID) {
			want.See = append(slices.Clone(want.See), f.ID)
		}
	}
	fields := d.scopeFields(want, x.nt, nil)
	pick := func(ids []string, may func(ScopeField) bool, what string) error {
		for _, id := range ids {
			if !slices.ContainsFunc(fields, func(f ScopeField) bool { return f.ID == id && may(f) }) {
				return badInput("fields", what+id)
			}
		}
		return nil
	}
	if err := pick(want.See, func(f ScopeField) bool { return f.MaySee && (f.ID != scope.NTHash || x.nt) }, "不能勾「看」的欄位："); err != nil {
		return want, err
	}
	return want, pick(want.Change, func(f ScopeField) bool { return f.MayChange }, "不能勾「改」的欄位：")
}

// SetScope 改服務帳號看得到誰、看得到和改得了什麼。
func (d *Desk) SetScope(name string, want scope.Scope) (*Plan, error) {
	return d.setScope(name, want, nil)
}

// setScope 的 from 是要改回去的時候，剛剛改成的樣子。現在已經不是那樣的話就不能改回去，那會蓋掉別人改的。
func (d *Desk) setScope(name string, want scope.Scope, from *scope.Scope) (*Plan, error) {
	return d.plan(func() (*Plan, error) {
		s, x, err := d.account(name, "能改服務帳號的範圍")
		if err != nil {
			return nil, err
		}
		if want, err = d.cleanScope(s, x, want); err != nil {
			return nil, err
		}
		if from != nil && !from.Equal(x.Scope) {
			return nil, notNow("剛剛改過之後又有人改了，不能直接改回去。先看它現在的樣子")
		}
		if want.Equal(x.Scope) {
			return nil, notNow("和現在一樣，沒有東西要改")
		}
		p := &Plan{
			Title: say("改", x.Label(), "看得到什麼"), Button: "改成這樣", action: "改服務帳號的範圍", target: x.target(),
			Will: d.scopeChanges(s, x.Scope, want), basis: slices.Clone(x.values),
			done: say(x.Label(), "改好了"), nothing: "範圍沒有改", Light: from != nil,
		}
		if from == nil {
			old := x.Scope
			p.undo = func() (*Plan, error) { return d.setScope(x.DN, old, &want) }
			p.notes = []string{"下一次查就照新的。用那個服務登入一次看看，不對的話可以馬上改回去"}
		}
		if len(p.Will) == 0 { // 只差在畫面上看不到的，例如服務的群組後來才建
			p.Will = []string{"更新它自己的服務是哪一個"}
		}
		p.aside = p.Will // 人數會自己變。原本的範圍有沒有被改過，看 basis
		if err := d.warnScope(p, s, x, want); err != nil {
			return nil, err
		}
		if want.Limited {
			p.steps = append(p.steps, step{text: "先用臨時帳號試，看得到的真的和這裡寫的一樣", look: true, run: func() (State, string, error) {
				return Done, "", d.tryScope(s, want)
			}})
		}
		p.steps = append(p.steps, step{text: "改成「" + d.scopeWords(want) + "」", run: func() (State, string, error) {
			return Done, "", d.writeScope(x, want, x.offMark())
		}})
		return p, nil
	})
}

func (d *Desk) warnScope(p *Plan, s *directory.Snapshot, x *ServiceAccount, want scope.Scope) error {
	gone, err := d.lost(x.asked, x.Scope, want, x.nt)
	if err != nil {
		return err
	}
	if len(gone) > 0 {
		p.Warn = append(p.Warn, fmt.Sprintf("它最近 %d 天查過%s，之後會查不到", AskedDays, strings.Join(gone, "、")))
	}
	if holds(x.asked, "memberOf") && d.seesGroups(x.Scope) && !d.seesGroups(want) && len(want.Own)+len(want.Within) > 0 {
		p.Warn = append(p.Warn, "它會看每個人在哪些群組，之後只看得到自己服務的那一個")
	}
	if x.AsksAll && !x.Scope.Limited && want.Limited {
		p.Warn = append(p.Warn, "它查的時候沒有說要哪些欄位，看不出少了哪個會出問題。改完馬上試一次")
	}
	if x.Roles != "" && !x.Scope.Limited && want.Limited {
		p.heed("它在 " + x.Roles + " 裡，現在能改那個角色能改的。限制之後就只剩下這裡勾的")
	}
	if x.nt && want.Limited && !want.CanSee(scope.NTHash) && (!x.Scope.Limited || x.Scope.CanSee(scope.NTHash)) {
		p.heed("它是用 NT hash 登入的。沒有勾 NT hash 的話，大家都會登不進去")
	}
	if want.Limited && len(inScope(s, want)) == 0 {
		p.heed("它會一個人都看不到，用它的服務誰都登不進去")
	}
	if more := without(want.Change, x.Scope.Change); len(more) > 0 {
		text := "拿到它密碼的人，就能改它看得到的人的" + strings.Join(d.fieldNames(more), "、")
		if slices.Contains(more, scope.Password) {
			text += "。改了別人的密碼就能用他登入"
		}
		p.heed(text)
	}
	return nil
}

func (x *ServiceAccount) offMark() *scope.Off {
	_, off, _ := scope.Parse(x.values)
	return off
}

// texts 是範圍那個欄位裡，不是範圍的字。
func (x *ServiceAccount) texts() []string {
	_, _, text := scope.Parse(x.values)
	return text
}

// writeScope 整個欄位換掉。
func (d *Desk) writeScope(x *ServiceAccount, sc scope.Scope, off *scope.Off, more ...directory.Mod) error {
	now, err := d.conn.Entry(x.DN, d.scopeAttr())
	if err != nil {
		return err
	}
	if !slices.Equal(slices.Sorted(slices.Values(now.All(d.scopeAttr()))), slices.Sorted(slices.Values(x.values))) {
		return errChanged // 用臨時帳號試的那幾秒，別人改了範圍或說明。整個換掉的話，他改的就不見了
	}
	values := sc.Values(x.texts(), off)
	return write(func() error {
		return d.conn.Modify(x.DN, append(more, directory.Replace(d.scopeAttr(), values...))...)
	}, d.hasValues(x.DN, d.scopeAttr(), values))
}

func (d *Desk) hasValues(entry, attr string, want []string) func() (bool, error) {
	return func() (bool, error) {
		e, err := d.conn.Entry(entry, attr)
		if err != nil {
			return false, err
		}
		return slices.Equal(slices.Sorted(slices.Values(e.All(attr))), slices.Sorted(slices.Values(want))), nil
	}
}

// SetServiceNote 改說明，寫這個服務在哪裡、誰在管。
func (d *Desk) SetServiceNote(name, note string) (*Plan, error) {
	note = strings.TrimSpace(note)
	return d.plan(func() (*Plan, error) {
		_, x, err := d.account(name, "能改服務帳號的說明")
		if err != nil {
			return nil, err
		}
		if strings.HasPrefix(strings.ToLower(note), scope.Prefix) || strings.ContainsAny(note, "\r\n") {
			return nil, badInput("note", "說明只能有一行，不能用 "+scope.Prefix+" 開頭")
		}
		if note == x.Note {
			return nil, notNow("和現在一樣，沒有東西要改")
		}
		p := &Plan{
			Title: say("改", x.Label(), "的說明"), Button: "存說明", action: "改服務帳號的說明", target: x.target(), Light: true,
			Will: []string{"說明改成：" + cmp.Or(note, "(空的)")}, done: "說明改好了",
		}
		p.steps = []step{{text: "改說明", run: func() (State, string, error) {
			old, err := d.conn.Entry(x.DN, "description")
			if err != nil {
				return 0, "", err
			}
			values := slices.DeleteFunc(old.All("description"), func(v string) bool { return !strings.HasPrefix(strings.ToLower(v), scope.Prefix) })
			if note != "" {
				values = append(values, note)
			}
			return Done, "", write(func() error { return d.conn.Modify(x.DN, directory.Replace("description", values...)) }, d.hasValues(x.DN, "description", values))
		}}}
		return p, nil
	})
}

// DisableService 讓它登不進去，開著的連線也馬上什麼都看不到。範圍會留著，恢復的時候放回去。
func (d *Desk) DisableService(name string) (*Plan, error) {
	return d.plan(func() (*Plan, error) {
		_, x, err := d.account(name, "能停用服務帳號")
		if err != nil {
			return nil, err
		}
		if x.offMark() != nil { // 只有 pwdEndTime 的是別的工具停的，開著的連線還看得到東西
			return nil, notNow(say(x.Label(), "已經停用了"))
		}
		p := &Plan{
			Title: say("停用", x.Label()), Button: "停用", action: "停用服務帳號", target: x.target(),
			Will: []string{"它不能再登入，開著的連線也馬上什麼都看不到", "用它的服務，大家都會登不進去"}, basis: slices.Clone(x.values),
			done: say(x.Label(), "停用了"), notes: []string{"隨時可以恢復，密碼和範圍都還在"},
		}
		if w := d.recently(x); w != "" {
			p.Warn = append(p.Warn, w)
		}
		p.steps = []step{{text: "停用", run: func() (State, string, error) {
			now := d.o.Now()
			return Done, "", d.writeScope(x, x.Scope, &scope.Off{At: now, By: d.uid}, directory.Replace("pwdEndTime", directory.FormatTime(now.Add(-time.Minute))))
		}}}
		return p, nil
	})
}

// EnableService 恢復成停用之前的樣子。
func (d *Desk) EnableService(name string) (*Plan, error) {
	return d.plan(func() (*Plan, error) {
		_, x, err := d.account(name, "能恢復服務帳號")
		if err != nil {
			return nil, err
		}
		if !x.Off {
			return nil, notNow(say(x.Label(), "沒有停用"))
		}
		p := &Plan{
			Title: say("恢復", x.Label()), Button: "恢復", action: "恢復服務帳號", target: x.target(), Light: true, basis: slices.Clone(x.values),
			Will: []string{"用原本的密碼就能登入", "範圍和停用之前一樣：" + x.Words}, done: say(x.Label(), "恢復了"),
		}
		p.steps = []step{{text: "恢復", run: func() (State, string, error) {
			return Done, "", d.writeScope(x, x.Scope, nil, directory.Replace("pwdEndTime"))
		}}}
		return p, nil
	})
}

// DeleteService 刪掉服務帳號。誰能用那個服務的群組會留著。
func (d *Desk) DeleteService(name string) (*Plan, error) {
	return d.plan(func() (*Plan, error) {
		s, x, err := d.account(name, "能刪除服務帳號")
		if err != nil {
			return nil, err
		}
		if x.Reader {
			return nil, notNow(x.Name + " 是設定檔 not_people 裡的，用它查人的主機或程式會壞掉，不能在這裡刪")
		}
		p := &Plan{
			Title: say("刪除", x.Label()), Button: "刪除", Type: x.Name, action: "刪除服務帳號", target: x.target(),
			Will: []string{"刪掉 " + x.DN + "，刪了就沒有了，密碼和範圍都不能復原", "用它的服務，大家都會登不進去"},
			done: say(x.Label(), "刪掉了"),
		}
		if w := d.recently(x); w != "" {
			p.Warn = append(p.Warn, w)
		}
		if g := s.Group(x.Group); g != nil {
			p.notes = append(p.notes, fmt.Sprintf("群組 %s 還在，裡面有 %d 個人", g.CN, len(g.Members)))
		}
		if x.Code != "" && slices.ContainsFunc(d.cfg.Services.List, func(c config.Service) bool { return cmp.Or(c.Account, c.Code) == x.Name }) {
			p.notes = append(p.notes, "設定檔的 services.list 還有 "+x.Code+"，服務不用了就把那一段也拿掉")
		}
		p.steps = []step{{text: "刪掉服務帳號", run: func() (State, string, error) {
			return Done, "", write(func() error {
				err := d.conn.Remove(x.DN)
				if directory.Is(err, directory.NotFound) {
					return nil
				}
				return err
			}, func() (bool, error) { ok, err := d.exists(x.DN)(); return !ok, err })
		}}}
		return p, nil
	})
}

// RenameService 用新的名字再建一個，範圍和說明都一樣。舊的留著，等服務換過去再刪，中間才不會有人登不進去。
func (d *Desk) RenameService(name, now string, pw secret.String) (*Plan, error) {
	now = strings.ToLower(strings.TrimSpace(now))
	return d.plan(func() (*Plan, error) {
		s, x, err := d.account(name, "能改服務帳號的名字")
		if err != nil {
			return nil, err
		}
		if x.Reader {
			return nil, notNow(x.Name + " 是設定檔 not_people 裡的，不能在這裡改名")
		}
		if x.Off { // 新的那個一建好就能登入，等於恢復了
			return nil, notNow(say(x.Label(), "停用中，先恢復才能換名字"))
		}
		if err := newAccountName(now); err != nil {
			return nil, err
		}
		if err := longEnough(pw); err != nil {
			return nil, err
		}
		account := dn.Join("cn", now, d.cfg.Services.AccountsBase)
		again := "到「服務帳號」找 " + now + "，有的話刪掉它，再做一次"
		switch e, err := d.conn.Entry(account, "description"); {
		case directory.Is(err, directory.NotFound):
		case err != nil:
			return nil, err
		case halfMade(e) != "":
			return nil, badInput("name", now+" 上次只建到一半，還不能用。到「服務帳號」刪掉它，再做一次")
		default:
			return nil, badInput("name", now+" 已經有了")
		}
		if err := d.nameFree("name", account); err != nil {
			return nil, err
		}
		p := &Plan{
			Title: say("把", x.Label(), "換成新的名字", now), Button: "建新的", action: "改服務帳號的名字", target: x.target(),
			Will: []string{"建一個新的服務帳號 " + account, "範圍和說明跟 " + x.Name + " 一樣", x.Name + " 先不動，服務不會斷"},
			done: now + " 建好了", notDone: now + " 沒有建完", goOn: again, unsure: again,
		}
		p.tell(d.settingsOf(account, x.Group, ""), d.renamed(x, now)...)
		n := newAccount{dn: account, pw: pw, scope: x.Scope, nt: false}
		if x.Note != "" {
			n.text = []string{x.Note}
		}
		p.steps, p.after = d.newAccountSteps(n), d.trySoon(s, n)
		return p, nil
	})
}

func (d *Desk) renamed(x *ServiceAccount, now string) []string {
	out := []string{"把那個服務設定裡的帳號和密碼換成新的這一組"}
	if x.Code != "" {
		out = append(out, "設定檔 services.list 的 "+x.Code+" 加上或改成 account: "+now+"，登入紀錄才認得出是它")
	}
	if x.nt {
		out = append(out, "它要讀 NT hash，所以改完設定檔還要重新套用一次權限規則 (setup 產生的 README.md 第 7 步)。做完之前不要換過去")
	}
	return append(out, "用它登入看看。都好了再回到「服務帳號」刪掉 "+x.Name)
}
