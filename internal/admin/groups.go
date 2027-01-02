package admin

import (
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"

	"ldapdesk/internal/config"
	"ldapdesk/internal/desk"
	"ldapdesk/internal/directory"
	"ldapdesk/internal/dn"
	"ldapdesk/internal/lang"
)

// groupsView 左邊是名單，右邊是一個群組。
type groupsView struct {
	frame
	List  groupList
	Group *groupView // 還沒選是 nil
}

type groupList struct {
	Full          bool // 佔滿整頁
	Q             string
	Keep          []pair // 搜尋的時候要留著的
	Found         string
	Before, After string // 找不到的時候說什麼，中間是他打的字。admin.js 也用這兩段
	Parts         []groupPart
}

type groupPart struct {
	ID, Title string
	Count     int // 符合搜尋的有幾個
	Hide      bool
	Items     []groupItem
}

type groupItem struct {
	Name, CN, URL string
	Note          string
	Count         int    // 幾個成員
	Find          string // admin.js 比對的字
	Hidden, On    bool
}

type sectionView struct {
	ID, Name string
	Groups   []groupView
}

type groupView struct {
	ID, Name, CN string
	Section      string
	BackURL      string // 關掉它，回到名單
	Note         string
	Count        string
	Members      []memberView
	AddURL       string // 加人，只有服務才有
	URL          string // 改它的所有屬性
	Admins       *groupView
	NoAdmins     bool // 這個服務沒有管理員的群組
}

type memberView struct {
	Who         personLink
	Org         string // 有兩個以上的組織才寫
	Gone        bool   // 已經沒有這個人了
	Group       bool   // 是一整個主機群組
	Primary     bool   // 名單上沒有他，是他的主要群組
	Broken, Off bool
}

// groups 是每個群組有誰。
func (c *call) groups() error {
	b, err := c.load()
	if err != nil {
		return err
	}
	list, err := b.Groups()
	if err != nil {
		return err
	}
	sections, id := sectionsOf(b.Snap, c.s.o.Config, list), c.r.URL.Query().Get("g")
	v := &groupsView{frame: c.frame(c.t("群組", "Groups"), "/groups")}
	if id != "" {
		if v.Group = find(sections, id); v.Group == nil {
			c.back = c.toGroups()
			return &desk.Error{Kind: desk.NotFound, Text: c.t("找不到群組", "Group not found")}
		}
		v.Title, v.Group.BackURL, id = v.Group.Name, c.groupURL(""), v.Group.ID
	}
	v.List = c.groupList(sections, id)
	return c.show("groups", v)
}

// find 找出一個群組。服務的管理員不在名單上，打開的是那個服務。
func find(all []sectionView, id string) *groupView {
	for _, s := range all {
		for i, g := range s.Groups {
			if g.ID == id || g.Admins != nil && g.Admins.ID == id {
				s.Groups[i].Section = s.Name
				return &s.Groups[i]
			}
		}
	}
	return nil
}

// groupURL 是打開一個群組的網址，搜尋的字不變。空的是名單。
func (c *call) groupURL(id string) string {
	q := url.Values{}
	if id != "" {
		q.Set("g", id)
	}
	if typed := c.r.URL.Query().Get("q"); typed != "" {
		q.Set("q", typed)
	}
	return withQuery("/groups", q)
}

// groupList 是名單，on 是右邊打開的那一個。
func (c *call) groupList(sections []sectionView, on string) groupList {
	l := groupList{Full: on == "", Q: strings.TrimSpace(c.r.URL.Query().Get("q")), Before: c.t("找不到群組：", "No groups match: ")}
	if on != "" {
		l.Keep = []pair{{"g", on}}
	}
	found := 0
	for _, s := range sections {
		p := groupPart{ID: s.ID, Title: s.Name}
		for _, g := range s.Groups {
			x := groupItem{Name: g.Name, CN: g.CN, URL: c.groupURL(g.ID), Note: g.Note, Count: len(g.Members), Find: desk.Findable(g.Name, g.CN), On: g.ID == on}
			if x.Hidden = !desk.Match(x.Find, l.Q); !x.Hidden {
				p.Count++
			}
			p.Items = append(p.Items, x)
		}
		p.Hide = p.Count == 0
		found += p.Count
		l.Parts = append(l.Parts, p)
	}
	switch {
	case l.Q == "":
	case found == 0:
		l.Found = l.Before + l.Q
	default:
		l.Found = c.t("%d 筆符合", "%d found", found)
	}
	return l
}

// sectionsOf 把同一段的群組放在一起，服務的管理員放在那個服務裡面。desk 給的已經照順序排好了。
func sectionsOf(snap *directory.Snapshot, cfg *config.Config, list []desk.GroupList) (all []sectionView) {
	admins, used := map[string]*groupView{}, map[string]bool{}
	codes := snap.Services()
	for _, g := range list {
		code := serviceOf(snap, g)
		x := groupOf(snap, cfg, g)
		if n := len(all); n == 0 || all[n-1].Name != g.Section.In(cfg.Lang) {
			all = append(all, sectionView{ID: "part-" + strconv.Itoa(n+1), Name: g.Section.In(cfg.Lang)})
		}
		s := &all[len(all)-1]
		if used[x.ID] { // 不同種的群組可以同名
			x.ID = g.DN
		}
		used[x.ID] = true
		if code != "" {
			x.AddURL = addURL(code)
			if of, ok := strings.CutSuffix(code, cfg.Services.AdminOnlySuffix); ok && slices.Contains(codes, of) {
				admins[of] = &x
				continue
			}
		}
		s.Groups = append(s.Groups, x)
	}
	for i := range all {
		for j := range all[i].Groups {
			g := &all[i].Groups[j]
			if code := strings.TrimPrefix(g.CN, cfg.Services.Prefix); g.AddURL != "" && !cfg.AdminOnly(code) {
				g.Admins = admins[code]
				g.NoAdmins = g.Admins == nil
			}
		}
	}
	return all
}

// serviceOf 是這個群組管哪個服務，不是服務的是空的。看 DN，別種群組可以同名。
func serviceOf(snap *directory.Snapshot, g desk.GroupList) string {
	codes := snap.Services()
	i := slices.IndexFunc(codes, func(code string) bool { return dn.Equal(snap.ServiceGroup(code).DN, g.DN) })
	if i < 0 {
		return ""
	}
	return codes[i]
}

func groupOf(snap *directory.Snapshot, cfg *config.Config, g desk.GroupList) groupView {
	n := len(g.Members)
	x := groupView{ID: "group-" + g.CN, Name: g.Name, CN: g.CN, URL: entryURL(g.DN), Note: g.Note, Count: cfg.T("%d 個成員", lang.N(n, "%d member", "%d members"), n)}
	if n == 0 {
		x.Count = cfg.T("無成員", "No members")
	}
	if slices.ContainsFunc(snap.Posix, func(p *directory.PosixGroup) bool { return dn.Equal(p.DN, g.DN) }) {
		x.ID = hostGroupID(g.Name)
	}
	for _, m := range g.Members {
		x.Members = append(x.Members, memberOf(snap, cfg, m))
	}
	return x
}

// hostGroupID 是主機群組在網址裡的編號。服務和主機群組可以同名，所以要分開。名字每一個都不一樣，cn 可能一樣。
func hostGroupID(name string) string { return "host-" + strings.ReplaceAll(name, " ", "-") }

func memberOf(snap *directory.Snapshot, cfg *config.Config, m desk.Member) memberView {
	x := memberView{Who: personLink{Name: m.Name, UID: m.UID}, Broken: m.Broken, Off: m.Off, Gone: m.Gone, Primary: m.Primary}
	if m.Known {
		x.Who.URL = personURL(m.UID)
		if p := snap.Person(m.UID); p != nil && len(cfg.Orgs) > 1 {
			if o := cfg.Org(p.Org); o != nil {
				x.Org = o.Name
			}
		}
		return x
	}
	name, isGroup := strings.CutPrefix(m.UID, "%")
	attr, value := dn.First(m.UID)
	switch {
	case isGroup:
		x.Group, x.Who = true, personLink{UID: name}
		if i := slices.IndexFunc(snap.Posix, func(g *directory.PosixGroup) bool { return g.CN == name }); i >= 0 {
			x.Who.URL = openGroup(hostGroupID(snap.PosixName(snap.Posix[i])))
		}
	case attr == "uid":
		x.Who.UID = value
	}
	return x
}

// openGroup 是打開一個群組，編號看 groupView.ID。
func openGroup(id string) string { return withQuery("/groups", url.Values{"g": {id}}) }

func addURL(code string) string { return "/groups/" + code + "/add" }

type addView struct {
	frame
	Typed   string
	Error   string
	Members []memberView // 已經有的人
	Back    menuItem
}

// add 把很多人一次加進一個服務。先看對到的是哪些人，再按一次才做。
func (c *call) add() error {
	code, cfg := c.r.PathValue("code"), c.s.o.Config
	c.back = menuItem{Name: c.toGroups().Name, URL: openGroup("group-" + cfg.Services.Prefix + code)}
	if c.asked() {
		return c.answer()
	}
	b, err := c.load()
	if err != nil {
		return err
	}
	list, err := b.Groups() // 不是系統管理員的在這裡擋下來
	if err != nil {
		return err
	}
	i := slices.IndexFunc(list, func(g desk.GroupList) bool { return serviceOf(b.Snap, g) == code })
	if i < 0 {
		return &desk.Error{Kind: desk.NotFound, Text: c.t("找不到服務", "Service not found")}
	}

	name := cfg.ServiceName(code)
	view := &addView{frame: c.frame(c.t("新增使用者到%s", "Add users to %s", name), "/groups"), Typed: c.form("who"), Members: groupOf(b.Snap, cfg, list[i]).Members, Back: c.back}
	status := http.StatusOK
	if c.r.Method == http.MethodPost {
		typed := strings.FieldsFunc(view.Typed, func(r rune) bool { return strings.ContainsRune("\n\r,;，、；\t", r) }) // lang:same
		err := c.propose(&ask{target: code, home: c.back, look: true, build: func(d *desk.Desk) (*desk.Plan, error) { return d.AddPeople(code, typed) }})
		if !desk.Is(err, desk.BadInput, desk.NotNow) { // 打的字要留著，改一個就好，不用整串重貼
			return err
		}
		view.Error, status = c.err(err), http.StatusUnprocessableEntity
	}
	c.s.write(c.w, status, "add", view)
	return nil
}
