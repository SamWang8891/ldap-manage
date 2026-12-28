package desk

import (
	"regexp"
	"slices"
	"strings"

	"github.com/go-ldap/ldap/v3"

	"ldapdesk/internal/diagnose"
	"ldapdesk/internal/directory"
	"ldapdesk/internal/dn"
	"ldapdesk/internal/store"
)

const (
	actRename    = "改帳號名稱"
	finishRename = "把帳號名稱改完" // 按鈕上的字
)

// NewName 是改帳號名稱要填的。
type NewName struct {
	UID  string
	Home bool // 家目錄也換成新名字的
	Mail bool // email 也換成新名字的
}

// renamed 是寫在 description 裡的記號，讀的那一半在 directory。
type renamed struct {
	from string
	NewName
}

func (r renamed) String() string {
	yes := map[bool]string{true: "yes", false: "no"}
	return directory.RenameMark + "from=" + r.from + " to=" + r.UID + " home=" + yes[r.Home] + " mail=" + yes[r.Mail]
}

// renamingOf 是這個人改到一半的名字，沒有就是 nil。
func renamingOf(p *directory.Person) *renamed {
	r := p.Renaming()
	if r == nil {
		return nil
	}
	return &renamed{r.From, NewName{UID: r.To, Home: r.Home, Mail: r.Mail}}
}

// halfRenamed 是名字換到一半的人現在不能刪的原因：群組裡可能還是舊的名字，收不到。只有記號、還沒換的不算，什麼都還沒動。
func (d *Desk) halfRenamed(p *directory.Person) error {
	r := p.Renaming()
	switch {
	case r == nil || !r.Started(p):
		return nil
	case d.rights.In(p.Org) != Admin:
		return notNow(say("他的帳號名稱只改了一半，要先請", d.cfg.Labels.Admin, "按「"+finishRename+"」"))
	}
	return notNow("他的帳號名稱只改了一半，先按「" + finishRename + "」")
}

// renaming 找出要改名的人。改到一半的話，用舊的和新的名字都找得到。
func (d *Desk) renaming(s *directory.Snapshot, uid string) (*directory.Person, *renamed, error) {
	for _, p := range s.People {
		if r := renamingOf(p); r != nil && (strings.EqualFold(r.from, uid) || p.UID == strings.ToLower(uid)) {
			return p, r, nil
		}
	}
	p, err := d.find(s, uid)
	return p, nil, err
}

// Rename 改帳號名稱。uid 是舊的。中間斷掉的話再做一次就會接下去，那時候看的是記號，n 不算。
// 只有還沒換、名字又被別人拿走的，才要給新的 n，不然永遠接不下去。
//
// 先留記號，再改帳號，再改每個寫著舊名字的地方，最後才拿掉記號。
func (d *Desk) Rename(uid string, n NewName) (*Plan, error) {
	return d.plan(func() (*Plan, error) {
		s, err := d.rawAllowed(nil)
		if err != nil {
			return nil, err
		}
		p, r, err := d.renaming(s, uid)
		if err != nil {
			return nil, err
		}
		if err := d.canRename(p); err != nil {
			return nil, err
		}
		o, spelled, before := d.cfg.Org(p.Org), p.Spelled(), ""
		var old *renamed // 接不下去的記號，換成新的
		if r != nil && spelled == r.from {
			if _, err := d.checkUID(o, r.UID, p.DN, d.whoHas); Is(err, BadInput) {
				if n.UID == "" {
					return nil, badInput("uid", "上次要改成 "+r.UID+"，還沒改就停了，現在這個名字不能用了。換一個名字")
				}
				old, r = r, nil
			} else if err != nil {
				return nil, err
			}
		}
		started := r != nil
		if !started {
			if n.UID, err = d.checkUID(o, n.UID, p.DN, d.whoHas); err != nil {
				return nil, err
			}
			if n.UID == spelled {
				return nil, badInput("uid", "他的帳號已經是這個名字了")
			}
			r = &renamed{spelled, n}
			if before, err = d.heldBefore(n.UID, n.UID+"@"+o.MailDomain, p); err != nil { // 改回自己以前的名字不用提醒
				return nil, err
			}
		}
		m := &renaming{d: d, snap: s, person: p, renamed: *r, to: dn.Join("uid", r.UID, dn.Parent(p.DN)), old: old}
		if err := m.look(o.MailDomain); err != nil {
			return nil, err
		}
		plan := &Plan{
			Title: say("把", p.Name(), "的帳號從", r.from, "改成", r.UID), Button: "改成 " + r.UID,
			Will: m.will(), Warn: m.warn(), action: actRename, target: strings.ToLower(r.from), near: []string{r.UID},
			done: say("帳號改成", r.UID, "了"), notDone: "帳號名稱沒有改完。再做一次會接下去",
			notes: []string{"請他每個服務都用新的名字重新登入", d.hostsRemember()},
		}
		if before != "" {
			plan.heed(before)
		}
		if !started {
			plan.steps = append(plan.steps, m.begin())
		}
		if spelled == r.from {
			plan.steps = append(plan.steps, m.rename(plan))
		}
		plan.steps = append(append(plan.steps, m.follow()...), m.finish())
		plan.after = func(rep *Report) { // 舊的名字之後查不到人，所以新的名字底下也記一筆。名字被別人拿走的不記，那是他的
			if len(rep.Steps) > 0 && rep.Steps[0].State == Done && !m.taken {
				if err := d.audit(actRename, r.UID, rep); err != nil {
					rep.Notes = append(rep.Notes, "新名字底下的操作紀錄沒有寫進去")
				}
			}
		}
		return plan, nil
	})
}

// canRename 說這個人現在能不能改帳號名稱，不能的話回傳原因。
func (d *Desk) canRename(p *directory.Person) error {
	attr, _ := dn.First(p.DN)
	switch {
	case d.me(p):
		return notNow(say("不能改自己的帳號名稱，改完就沒有權限了。請另一位", d.cfg.Labels.Admin, "做，或用", AdminUID, "登入"))
	case d.cfg.Org(p.Org) != nil && attr != "uid":
		return notNow("不能在這裡改他的帳號名稱。" + strings.TrimSuffix(diagnose.NameNote(p), "。"))
	case d.cfg.Org(p.Org) == nil:
		return notNow("他不在任何一個組織底下，要先搬進去才能改帳號名稱")
	case p.Mark != nil && p.Mark.Kind == directory.Creating:
		return notNow("他的帳號還沒建完，要先按「" + finishCreate + "」")
	}
	return nil
}

// renaming 是一次改名要用到的東西。
type renaming struct {
	renamed
	d      *Desk
	snap   *directory.Snapshot
	person *directory.Person
	to     string             // 新的 DN
	lists  []*directory.Entry // 用帳號記成員，而且寫著舊名字的
	change []directory.Mod    // 最後一起改的欄位
	fields []string           // 上面那些給人看的話
	old    *renamed           // 要換掉的舊記號
	taken  bool               // 剛要改的時候，新的名字被別人拿走了
}

// look 找出每個寫著舊名字的地方。群組裡的 DN 不用找，LDAP 會自己換。
func (m *renaming) look(domain string) error {
	old := ldap.EscapeFilter(m.from)
	found, err := m.d.conn.Search(m.d.cfg.LDAP.Base, directory.Sub, "(|(memberUid="+old+")(sudoUser="+old+"))", "cn", "memberUid", "sudoUser")
	if err != nil {
		return err
	}
	m.lists = found
	e, err := m.d.conn.Entry(m.person.DN, "cn", "homeDirectory", "mail")
	if err != nil {
		return err
	}
	set := func(attr, text, value string) {
		if e.Get(attr) != value {
			m.change = append(m.change, directory.Replace(attr, value))
			m.fields = append(m.fields, text+" "+value)
		}
	}
	if hasFold(e.All("cn"), m.from) {
		set("cn", "名稱 (cn) 改成", m.UID)
	}
	if m.Home {
		set("homeDirectory", "家目錄改成", home(m.d.cfg, m.UID))
	}
	if m.Mail {
		set("mail", "email 改成", m.UID+"@"+domain)
	}
	return nil
}

func (m *renaming) will() []string {
	out := append([]string{"帳號從 " + m.from + " 改成 " + m.UID + "，密碼不變"}, m.fields...)
	var names []string
	for _, g := range m.groups() {
		names = append(names, groupName(m.d.cfg, g))
	}
	for _, e := range m.lists {
		names = append(names, e.Get("cn"))
	}
	if len(names) > 0 {
		out = append(out, "這些群組和 sudo 規則裡的名字會跟著改："+strings.Join(names, "、"))
	}
	return out
}

func (m *renaming) warn() []string {
	services := "每個服務"
	if codes := m.snap.ServicesOf(m.person); len(codes) > 0 {
		services = "每個服務 (" + m.d.serviceNames(codes) + ") "
	}
	out := []string{
		say(services, "都會當成是新的人，他在裡面的舊帳號和資料會留在舊的名字底下。要先問管那些服務的人怎麼接過來"),
		"他在主機上的檔案還是他的，因為主機認的是編號。排程和設定檔裡直接寫舊名字的地方，要自己改",
		"以前的登入紀錄和操作紀錄還在 " + m.from + " 底下，要用舊的名字找",
	}
	if m.Home {
		out = append(out, "主機上的家目錄不會跟著搬，要自己把資料夾改成新的名字")
	}
	if m.Mail {
		out = append(out, "email 也換掉的話，用 email 認人的服務也認不出他。舊的 email 還收不收得到信，要看郵件伺服器")
	}
	if m.person.PwdReset {
		out = append(out, "他還沒設自己的密碼。之前給他的設密碼連結不能用了，要再產生一個新的給他")
	}
	return out
}

// groups 是用 DN 記成員、而且有他的群組。
func (m *renaming) groups() []*directory.Group {
	return slices.DeleteFunc(slices.Clone(m.snap.Groups), func(g *directory.Group) bool { return !g.Has(m.person.DN) && !m.person.InMemberOf(g.DN) })
}

func (m *renaming) begin() step {
	return step{text: "先留下記號，中斷了才接得下去", run: func() (State, string, error) {
		mark := m.renamed.String()
		mods := []directory.Mod{directory.Add("description", mark)}
		if m.old != nil {
			mods = append(mods, directory.Delete("description", m.old.String()))
		}
		return Done, "", write(func() error { return m.d.conn.Modify(m.person.DN, mods...) }, func() (bool, error) {
			e, err := m.d.conn.Entry(m.person.DN, "description")
			return err == nil && slices.Contains(e.All("description"), mark), err
		})
	}}
}

// rename 換帳號自己的名字。剛好有人先拿走的話，記號要拿掉，不然之後每次都只會接著改成那個拿不到的名字。
func (m *renaming) rename(plan *Plan) step {
	return step{text: "帳號改成 " + m.UID, run: func() (State, string, error) {
		err := write(func() error { _, err := m.d.conn.Rename(m.person.DN, m.UID); return err }, m.d.exists(m.to))
		if directory.Is(err, directory.Exists) || directory.IsDuplicate(err, "uid") {
			m.taken = true
			if left := m.d.conn.Modify(m.person.DN, directory.Delete("description", m.renamed.String())); left == nil {
				plan.notDone = "帳號名稱沒有改，新的名字剛剛被別人拿走了。換一個名字再改一次"
			}
		}
		return Done, "", err
	}}
}

// follow 是改每一個寫著舊名字的地方。用 DN 的 LDAP 會自己換，這裡只是確認。
func (m *renaming) follow() []step {
	var out []step
	for _, g := range m.groups() {
		out = append(out, step{text: say("確認", groupName(m.d.cfg, g)), soft: true, run: func() (State, string, error) {
			state, note, err := m.d.join(g.DN, m.to)
			if state == Skipped {
				return Done, "", err
			}
			return state, note, err
		}})
	}
	for _, e := range m.lists {
		var mods []directory.Mod
		var gone []string
		for _, attr := range []string{"memberUid", "sudoUser"} {
			have := e.All(attr)
			old := directory.ListedAs(have, m.from)
			if len(old) == 0 {
				continue
			}
			if !slices.Contains(have, m.UID) {
				mods = append(mods, directory.Add(attr, m.UID))
			}
			mods, gone = append(mods, directory.Delete(attr, old...)), append(gone, old...)
		}
		out = append(out, step{text: say("改", e.Get("cn"), "裡的名字"), soft: true, run: func() (State, string, error) {
			return Done, "", write(func() error { return m.d.conn.Modify(e.DN, mods...) }, func() (bool, error) {
				now, err := m.d.conn.Entry(e.DN, "memberUid", "sudoUser")
				if err != nil {
					return false, err
				}
				return len(minus(gone, slices.Concat(now.All("memberUid"), now.All("sudoUser")))) == len(gone), nil
			})
		}})
	}
	return append(out, step{text: "確認沒有別的地方還寫著舊的名字", soft: true, run: m.leftovers})
}

// dnAttrs 是可能寫著他的 DN 的欄位。主管這幾個 LDAP 通常會自己換，但要看 server 怎麼設。
var dnAttrs = []string{"uniqueMember", "member", "manager", "owner", "secretary", "seeAlso", "roleOccupant"}

func (m *renaming) leftovers() (State, string, error) {
	old := dn.Join("uid", m.from, dn.Parent(m.person.DN))
	if dn.Equal(old, m.to) { // 只改了大小寫
		return Done, "", nil
	}
	var filter strings.Builder
	for _, a := range dnAttrs {
		filter.WriteString("(" + a + "=" + ldap.EscapeFilter(old) + ")")
	}
	list, err := m.d.conn.Search(m.d.cfg.LDAP.Base, directory.Sub, "(|"+filter.String()+")", dnAttrs...)
	if err != nil {
		return 0, "", err
	}
	for _, e := range list {
		var mods []directory.Mod
		for _, a := range e.Attrs {
			is := func(want string) func(string) bool { return func(v string) bool { return dn.Equal(v, want) } }
			i := slices.IndexFunc(a.Values, is(old))
			if i < 0 {
				continue
			}
			if !slices.ContainsFunc(a.Values, is(m.to)) {
				mods = append(mods, directory.Add(a.Name, m.to))
			}
			mods = append(mods, directory.Delete(a.Name, a.Values[i]))
		}
		// 剛好 LDAP 自己也在換的話，要加的已經有了，或要刪的已經沒了
		if err := m.d.conn.Modify(e.DN, mods...); err != nil && !directory.Is(err, directory.Gone, directory.Already) {
			return 0, "", err
		}
	}
	return Done, "", nil
}

// renameNote 是改完的那一步，會留在操作紀錄裡。之後要靠它知道誰以前叫什麼，看 renamedIn。
func renameNote(from, to string) string {
	return "標成已經從「" + from + "」改成「" + to + "」"
}

var reRenamed = regexp.MustCompile(renameNote("(.*?)", "(.*?)"))

// renamedIn 是這一筆操作紀錄把誰改成了誰，都是小寫。沒有改完的，和以前沒有記的，是空的。
func renamedIn(a store.Audit) (from, to string) {
	m := reRenamed.FindStringSubmatch(a.Detail)
	if m == nil || a.Action != actRename || a.Result != "ok" {
		return "", ""
	}
	return strings.ToLower(m[1]), strings.ToLower(m[2])
}

func (m *renaming) finish() step {
	text := strings.Join(append([]string{renameNote(m.from, m.UID)}, m.fields...), "、")
	return step{text: text, run: func() (State, string, error) {
		mark := m.renamed.String()
		mods := append(slices.Clone(m.change), directory.Delete("description", mark))
		return Done, "", write(func() error { return m.d.conn.Modify(m.to, mods...) }, func() (bool, error) {
			e, err := m.d.conn.Entry(m.to, "description")
			return err == nil && !slices.Contains(e.All("description"), mark), err
		})
	}}
}
