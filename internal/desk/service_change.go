package desk

import (
	"cmp"
	"slices"
	"strings"
	"time"

	"ldapdesk/internal/config"
	"ldapdesk/internal/directory"
	"ldapdesk/internal/dn"
	"ldapdesk/internal/lang"
	"ldapdesk/internal/scope"
	"ldapdesk/internal/secret"
)

// account 重新讀一次，找出這個服務帳號。
func (d *Desk) account(name string) (*directory.Snapshot, *ServiceAccount, error) {
	if !d.rights.Admin {
		return nil, nil, d.onlyAdmin()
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
		return d.t("仍在使用，最近一次：%s", "Still in use. Last seen: %s", x.UsedAt)
	case x.LogNote != "":
		return d.t("%s，無法確認是否仍在使用", "%s. Can't tell whether it's still in use", x.LogNote)
	}
	return ""
}

// ruled 說權限規則認不認得這個 not_people 的帳號 (internal/acl 的 limits)。規則比的是這個寫法的 DN，別的寫了範圍也沒有用，它還是看得到每一個人。
func (d *Desk) ruled(account string) bool {
	return slices.ContainsFunc(d.cfg.Orgs, func(o config.Org) bool {
		return slices.ContainsFunc(d.cfg.NotPeople, func(n string) bool { return dn.Equal(account, dn.Join("uid", n, o.OU)) })
	})
}

// cleanScope 拿掉不能有的，補上它自己的服務。
func (d *Desk) cleanScope(s *directory.Snapshot, x *ServiceAccount, want scope.Scope) (scope.Scope, error) {
	if !want.Limited {
		return scope.Scope{}, nil
	}
	if x.Reader && !d.ruled(x.DN) {
		return want, refuse(NotNow, "ACL 無法限制此帳號。DN 需以 uid= 開頭，並直接位於組織的 OU 底下，目前為%s", "The ACL can't limit this account. Its DN must start with uid= and be directly in an organization's OU. It's now %s", x.DN)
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
			return want, wrongInput("who", "找不到組織或服務：%s", "Organization or service not found: %s", w)
		}
	}
	// 可寫入就可讀取，ACL 也是這樣，所以讀取一起勾。勾了讀取還會看到群組那些的不行，那是多給的
	for _, f := range d.cfg.Services.Scope.Fields {
		if want.CanChange(f.ID) && len(f.See) > 0 && len(f.Entries) == 0 && !want.CanSee(f.ID) {
			want.See = append(slices.Clone(want.See), f.ID)
		}
	}
	fields := d.scopeFields(want, x.nt, nil)
	pick := func(ids []string, may func(ScopeField) bool, bad lang.Text) error {
		for _, id := range ids {
			if !slices.ContainsFunc(fields, func(f ScopeField) bool { return f.ID == id && may(f) }) {
				return wrongInput("fields", bad.ZH, bad.EN, id)
			}
		}
		return nil
	}
	if err := pick(want.See, func(f ScopeField) bool { return f.MaySee && (f.ID != scope.NTHash || x.nt) }, lang.Text{ZH: "無法設為可讀取：%s", EN: "Can't be made readable: %s"}); err != nil {
		return want, err
	}
	return want, pick(want.Change, func(f ScopeField) bool { return f.MayChange }, lang.Text{ZH: "無法設為可寫入：%s", EN: "Can't be made writable: %s"})
}

// SetScope 改服務帳號看得到誰、看得到和改得了什麼。
func (d *Desk) SetScope(name string, want scope.Scope) (*Plan, error) {
	return d.setScope(name, want, nil)
}

// setScope 的 from 是要改回去的時候，剛剛改成的樣子。現在已經不是那樣的話就不能改回去，那會蓋掉別人改的。
func (d *Desk) setScope(name string, want scope.Scope, from *scope.Scope) (*Plan, error) {
	return d.plan(func() (*Plan, error) {
		s, x, err := d.account(name)
		if err != nil {
			return nil, err
		}
		if want, err = d.cleanScope(s, x, want); err != nil {
			return nil, err
		}
		if from != nil && !from.Equal(x.Scope) {
			return nil, refuse(NotNow, "可見範圍之後又有變更，無法復原。請先確認目前設定", "The scope has changed since, so this can't be undone. Check the current settings first")
		}
		if want.Equal(x.Scope) {
			return nil, noChange("未變更", "No changes")
		}
		p := &Plan{
			Title: d.t("變更%s的可見範圍", "Change scope of %s", x.Label()), Button: d.t("套用", "Apply"), action: actServiceScope, target: x.target(),
			Will: d.scopeChanges(s, x.Scope, want, x.nt), was: x.Seen(),
			done: d.t("已變更%s的可見範圍", "Scope changed for %s", x.Label()), nothing: d.t("可見範圍未變更", "Scope not changed"), Light: from != nil,
		}
		if from == nil {
			old := x.Scope
			p.undo = func() (*Plan, error) { return d.setScope(x.DN, old, &want) }
			p.notes = []string{d.t("下次查詢起生效。請用該服務登入測試，有問題可立即復原", "Applies from the next query. Sign in to the service to test it. You can undo this right away")}
		}
		if len(p.Will) == 0 { // 只差在畫面上看不到的，例如服務的群組後來才建
			p.Will = []string{d.t("更新所屬服務的群組", "Update the group of its own service")}
		}
		p.aside = p.Will // 人數會自己變。原本的範圍有沒有被改過，看 was：別人剛收回一項的話，這次會變成加回去
		if err := d.warnScope(p, s, x, want); err != nil {
			return nil, err
		}
		if want.Limited {
			p.steps = append(p.steps, step{text: d.t("用臨時帳號驗證可見範圍", "Verify the scope with a temporary account"), look: true, run: func() (State, string, error) {
				return Done, "", d.tryScope(s, want)
			}})
		}
		p.steps = append(p.steps, step{text: d.setScopeTo(want, x.nt), run: func() (State, string, error) {
			return Done, "", d.writeScope(x, want, x.offMark())
		}})
		return p, nil
	})
}

func (d *Desk) setScopeTo(s scope.Scope, nt bool) string {
	words := d.scopeWords(s)
	if nt && !s.Limited {
		words = d.andNT(words)
	}
	return d.t("可見範圍設為「%s」", `Set scope to "%s"`, words)
}

func (d *Desk) warnScope(p *Plan, s *directory.Snapshot, x *ServiceAccount, want scope.Scope) error {
	gone, err := d.lost(x.asked, func(a string) bool { return d.canRead(x.Scope, a, x.nt) }, want, x.nt)
	if err != nil {
		return err
	}
	if len(gone) > 0 {
		p.Warn = append(p.Warn, d.t("最近%d天查詢過%s，變更後無法讀取", "Queried in the last %d days and no longer readable: %s", AskedDays, d.cfg.Lang.Join(gone)))
	}
	if holds(x.asked, "memberOf") && d.seesGroups(x.Scope) && !d.seesGroups(want) && len(want.Own)+len(want.Within) > 0 {
		p.Warn = append(p.Warn, d.t("此帳號會讀取 memberOf，變更後只能看到自己服務的群組", "This account reads memberOf. It will only see its own service's group"))
	}
	if x.AsksAll && !x.Scope.Limited && want.Limited {
		p.Warn = append(p.Warn, d.t("查詢時未指定屬性，無法判斷缺少哪些會出錯。變更後請立即測試", "Its queries don't name attributes, so there's no telling which missing ones will break it. Test right after the change"))
	}
	if x.Roles != "" && !x.Scope.Limited && want.Limited {
		p.heed(d.t("此帳號屬於%s，目前擁有該角色的權限。限制後只保留此處勾選的權限", "This account is in %s and has that role's rights. Once limited, it keeps only what's selected here", x.Roles))
	}
	if x.Scope.Limited && !want.Limited {
		if x.nt {
			p.heed(d.t("取得此帳號密碼的人可讀取所有使用者的 NT hash，NT hash 等同密碼", "Anyone with this account's password can read every user's NT hash, which is equivalent to their password"))
		}
		if x.Roles != "" {
			p.heed(d.t("此帳號屬於%s，不限制時同時擁有該角色的權限", "This account is in %s. Without a limit, it also has that role's rights", x.Roles))
		}
	}
	if x.nt && want.Limited && !want.CanSee(scope.NTHash) && (!x.Scope.Limited || x.Scope.CanSee(scope.NTHash)) {
		p.heed(d.t("此服務以 NT hash 驗證密碼，未勾選 NT hash 會導致所有使用者無法登入", "This service checks passwords with the NT hash. Without it, no one can sign in"))
	}
	if want.Limited && len(inScope(s, want)) == 0 {
		p.heed(d.t("範圍內沒有任何使用者，使用此帳號的服務將無人可登入", "No users are in scope. No one can sign in to services that use this account"))
	}
	if more := without(want.Change, x.Scope.Change); len(more) > 0 {
		text := d.t("取得此帳號密碼的人可變更範圍內使用者的%s", "Anyone with this account's password can change these for users in scope: %s", d.cfg.Lang.Join(d.fieldNames(more)))
		if slices.Contains(more, scope.Password) {
			text = d.t("%s。變更密碼後即可以該使用者身分登入", "%s. After changing a password, they can sign in as that user", text)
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

// Seen 是範圍那個欄位現在的樣子的代號，裡面也有說明。表單帶著它，送出的時候才知道中間有沒有別人改過。
func (x *ServiceAccount) Seen() string { return seen(x.values) }

// NoteSeen 是說明現在的樣子的代號。說明可以有好幾行，放在表單裡瀏覽器會拿掉換行，所以不能帶原文回來比。
func (x *ServiceAccount) NoteSeen() string { return seen(x.notes) }

// writeScope 換掉範圍，說明照舊。
func (d *Desk) writeScope(x *ServiceAccount, sc scope.Scope, off *scope.Off, more ...directory.Mod) error {
	now, err := d.conn.Entry(x.DN, d.scopeAttr())
	if err != nil {
		return err
	}
	if seen(now.All(d.scopeAttr())) != x.Seen() {
		return errChanged // 用臨時帳號試的那幾秒，別人改了範圍或說明
	}
	return d.swap(x.DN, d.scopeAttr(), x.values, sc.Values(x.texts(), off), more...)
}

// swap 把欄位的 old 換成 now。原本的值要都還在才會寫，剛好有人改掉一個的話整個不算，別人剛加的也不會蓋掉。
func (d *Desk) swap(entry, attr string, old, now []string, more ...directory.Mod) error {
	if len(old) > 0 {
		more = append(more, directory.Delete(attr, old...))
	}
	if len(now) > 0 {
		more = append(more, directory.Add(attr, now...))
	}
	return write(func() error {
		err := d.conn.Modify(entry, more...)
		if directory.Is(err, directory.Gone, directory.Already) {
			return errChanged
		}
		return err
	}, func() (bool, error) {
		e, err := d.conn.Entry(entry, attr)
		if err != nil {
			return false, err
		}
		have := e.All(attr)
		return len(minus(now, have)) == 0 && !slices.ContainsFunc(minus(old, now), func(v string) bool { return slices.Contains(have, v) }), nil
	})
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
		_, x, err := d.account(name)
		if err != nil {
			return nil, err
		}
		if strings.HasPrefix(strings.ToLower(note), scope.Prefix) || strings.ContainsAny(note, "\r\n") {
			return nil, badNote()
		}
		if note == x.Note {
			return nil, noChange("未變更", "No changes")
		}
		p := &Plan{
			Title: d.t("變更%s的說明", "Change description of %s", x.Label()), Button: d.t("儲存", "Save"), action: actServiceNote, target: x.target(), Light: true, was: x.Note,
			Will: []string{d.t("說明改為「%s」", `Set description to "%s"`, note)}, done: d.t("已儲存說明", "Description saved"),
		}
		if note == "" {
			p.Will = []string{d.t("清除說明", "Clear the description")}
		}
		p.steps = []step{{text: d.t("變更說明", "Change description"), run: func() (State, string, error) {
			return Done, "", d.swap(x.DN, "description", x.notes, some(note))
		}}}
		return p, nil
	})
}

// DisableService 讓它登不進去，開著的連線也馬上什麼都看不到。範圍會留著，恢復的時候放回去。
func (d *Desk) DisableService(name string) (*Plan, error) {
	return d.plan(func() (*Plan, error) {
		_, x, err := d.account(name)
		if err != nil {
			return nil, err
		}
		if x.offMark() != nil { // 只有 pwdEndTime 的是別的工具停的，開著的連線還看得到東西
			return nil, refuse(NotNow, "%s已停用", "%s is already disabled", x.Label())
		}
		p := &Plan{
			Title: d.t("停用%s", "Disable %s", x.Label()), Button: d.t("停用", "Disable"), action: actServiceDisable, target: x.target(),
			Will:  []string{d.t("此帳號無法登入，已開啟的連線立即失去讀取權限", "This account can't sign in, and open connections lose read access immediately"), serviceDown(d.cfg.Lang)},
			basis: slices.Clone(x.values), done: d.t("已停用%s", "%s disabled", x.Label()),
			notes: []string{d.t("可隨時恢復，密碼與可見範圍會保留", "You can restore it anytime. The password and scope are kept")},
		}
		if w := d.recently(x); w != "" {
			p.Warn = append(p.Warn, w)
		}
		p.steps = []step{{text: p.Button, run: func() (State, string, error) {
			now := d.o.Now()
			return Done, "", d.writeScope(x, x.Scope, &scope.Off{At: now, By: d.uid}, directory.Replace("pwdEndTime", directory.FormatTime(now.Add(-time.Minute))))
		}}}
		return p, nil
	})
}

// EnableService 恢復成停用之前的樣子。
func (d *Desk) EnableService(name string) (*Plan, error) {
	return d.plan(func() (*Plan, error) {
		_, x, err := d.account(name)
		if err != nil {
			return nil, err
		}
		if !x.Off {
			return nil, refuse(NotNow, "%s未停用", "%s isn't disabled", x.Label())
		}
		p := &Plan{
			Title: d.t("恢復%s", "Restore %s", x.Label()), Button: d.t("恢復", "Restore"), action: actServiceRestore, target: x.target(), Light: true, basis: slices.Clone(x.values),
			Will: []string{d.t("可用原密碼登入", "The original password works again"), d.t("可見範圍恢復為「%s」", `Set scope back to "%s"`, x.Words)}, done: d.t("已恢復%s", "%s restored", x.Label()),
		}
		p.steps = []step{{text: p.Button, run: func() (State, string, error) {
			return Done, "", d.writeScope(x, x.Scope, nil, directory.Replace("pwdEndTime"))
		}}}
		return p, nil
	})
}

// DeleteService 刪掉服務帳號。誰能用那個服務的群組會留著。
func (d *Desk) DeleteService(name string) (*Plan, error) {
	return d.plan(func() (*Plan, error) {
		s, x, err := d.account(name)
		if err != nil {
			return nil, err
		}
		if x.Reader {
			return nil, refuse(NotNow, "%s列在設定檔的 not_people，主機或程式用它查詢使用者，無法在此刪除", "%s is listed in not_people in the config file. Hosts or programs use it to look up users, so it can't be deleted here", x.Name)
		}
		p := &Plan{
			Title: d.t("刪除%s", "Delete %s", x.Label()), Button: d.t("刪除", "Delete"), Type: x.Name, action: actServiceDelete, target: x.target(),
			Will: []string{d.t("刪除%s，密碼與可見範圍無法復原", "Delete %s. Its password and scope can't be recovered", x.DN), serviceDown(d.cfg.Lang)},
			done: d.t("已刪除%s", "%s deleted", x.Label()),
		}
		if w := d.recently(x); w != "" {
			p.Warn = append(p.Warn, w)
		}
		if g := s.Group(x.Group); g != nil {
			p.notes = append(p.notes, d.t("群組%s仍保留，有%d個成員", lang.N(len(g.Members), "Group %s is kept, with %d member", "Group %s is kept, with %d members"), g.CN, len(g.Members)))
		}
		if x.Code != "" && slices.ContainsFunc(d.cfg.Services.List, func(c config.Service) bool { return cmp.Or(c.Account, c.Code) == x.Name }) {
			p.notes = append(p.notes, d.t("設定檔的 services.list 仍有%s，不再使用此服務時請一併移除", "services.list in the config file still has %s. Remove it too if the service is no longer used", x.Code))
		}
		p.steps = []step{{text: d.act(actServiceDelete), run: func() (State, string, error) {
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
		s, x, err := d.account(name)
		if err != nil {
			return nil, err
		}
		if x.Reader {
			return nil, refuse(NotNow, "%s列在設定檔的 not_people，無法在此重新命名", "%s is listed in not_people in the config file, so it can't be renamed here", x.Name)
		}
		if x.Off { // 新的那個一建好就能登入，等於恢復了
			return nil, refuse(NotNow, "%s已停用，請先恢復再重新命名", "%s is disabled. Restore it before renaming", x.Label())
		}
		if err := newAccountName(now); err != nil {
			return nil, err
		}
		if err := longEnough(pw); err != nil {
			return nil, err
		}
		account := dn.Join("cn", now, d.cfg.Services.AccountsBase)
		again := d.t("請到「服務帳號」檢查%s，若存在請刪除後重試", "Check Service accounts for %s. If it's there, delete it and try again", now)
		switch e, err := d.conn.Entry(account, "description"); {
		case directory.Is(err, directory.NotFound):
		case err != nil:
			return nil, err
		case halfMade(e) != "":
			return nil, wrongInput("name", "%s建立未完成，無法使用。請到「服務帳號」刪除後重試", "%s was never fully set up and can't be used. Delete it in Service accounts and try again", now)
		default:
			return nil, wrongInput("name", "%s已存在", "%s already exists", now)
		}
		if err := d.nameFree("name", account); err != nil {
			return nil, err
		}
		p := &Plan{
			Title: d.t("將%s重新命名為%s", "Rename %s to %s", x.Label(), now), Button: d.t("建立新帳號", "Create new account"), action: actServiceName, target: x.target(),
			Will: []string{
				d.t("建立服務帳號%s", "Create service account %s", account), d.t("沿用%s的可見範圍與說明", "Copy the scope and description from %s", x.Name),
				d.t("保留%s，服務不中斷", "Keep %s so the service isn't interrupted", x.Name),
			},
			done: d.t("已建立%s", "%s created", now), notDone: d.t("%s建立未完成", "%s setup incomplete", now), goOn: again, unsure: again,
		}
		d.tell(p, d.settingsOf(account, x.Group, ""), d.renamed(x, now)...)
		n := newAccount{dn: account, pw: pw, scope: x.Scope, nt: false}
		if x.Note != "" {
			n.text = []string{x.Note}
		}
		p.steps, p.after = d.newAccountSteps(n), d.trySoon(s, n)
		return p, nil
	})
}

func (d *Desk) renamed(x *ServiceAccount, now string) []string {
	out := []string{d.t("請將該服務設定中的帳號與密碼改為新的", "Update the service's settings with the new account and password")}
	if x.Code != "" {
		out = append(out, d.t("請在設定檔 services.list 的%s設定%s，登入紀錄才能辨識", "In the config file, set %[2]s for %[1]s in services.list so sign-ins are recognized", x.Code, "account: "+now))
	}
	if x.nt {
		out = append(out, d.t("此帳號需讀取 NT hash：修改設定檔後請重新套用 ACL（setup 產生的 README.md 第 7 步），完成前請勿切換", "This account reads the NT hash. After editing the config file, apply the ACL again (step 7 of the README.md that setup generated). Don't switch before that"))
	}
	return append(out, d.t("確認新帳號可登入後，請到「服務帳號」刪除%s", "Once the new account works, delete %s in Service accounts", x.Name))
}
