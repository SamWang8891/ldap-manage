package admin

import (
	"errors"
	"net/http"
	"slices"
	"strconv"
	"strings"

	"ldapdesk/internal/config"
	"ldapdesk/internal/desk"
	"ldapdesk/internal/directory"
	"ldapdesk/internal/dn"
	"ldapdesk/internal/words"
)

type groupsView struct {
	frame
	Sections []sectionView
}

type sectionView struct {
	ID, Name string
	Groups   []groupView
}

type groupView struct {
	ID, Name, CN string
	Note         string
	Count        string
	Members      []memberView
	AddURL       string // 加人，只有服務才有
	URL          string // 改它的全部欄位
	Admins       *groupView
	NoAdmins     bool // 這個服務沒有管理員的群組
}

type memberView struct {
	Who         personLink
	Org         string // 有兩個以上的組織才寫
	Gone        bool   // 已經沒有這個人了
	Group       bool   // 是一整個主機群組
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
	return c.show("groups", &groupsView{c.frame("群組", "/groups"), sectionsOf(b.Snap, c.s.o.Config, list)})
}

// sectionsOf 把同一段的群組放在一起，服務的管理員放在那個服務裡面。desk 給的已經照順序排好了。
func sectionsOf(snap *directory.Snapshot, cfg *config.Config, list []desk.GroupList) (all []sectionView) {
	admins := map[string]*groupView{}
	codes := snap.Services()
	for _, g := range list {
		code, service := strings.CutPrefix(g.CN, cfg.Services.Prefix)
		service = service && slices.Contains(codes, code) && g.Section == "服務"
		x := groupOf(snap, cfg, g)
		if n := len(all); n == 0 || all[n-1].Name != g.Section {
			all = append(all, sectionView{ID: "part-" + strconv.Itoa(n+1), Name: g.Section})
		}
		s := &all[len(all)-1]
		if service {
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

func groupOf(snap *directory.Snapshot, cfg *config.Config, g desk.GroupList) groupView {
	x := groupView{ID: groupID(g.Section, g.Name, g.CN), Name: g.Name, CN: g.CN, URL: entryURL(g.DN), Note: g.Note, Count: strconv.Itoa(len(g.Members)) + " 個成員"}
	if len(g.Members) == 0 {
		x.Count = "沒有成員"
	}
	for _, m := range g.Members {
		x.Members = append(x.Members, memberOf(snap, cfg, m))
	}
	return x
}

// groupID 是頁面裡的位置。服務和主機群組可以同名，所以要分開。
func groupID(section, name, cn string) string {
	if section == "主機群組" {
		return "host-" + strings.ReplaceAll(name, " ", "-") // 名字每一個都不一樣，cn 可能一樣
	}
	return "group-" + cn
}

func memberOf(snap *directory.Snapshot, cfg *config.Config, m desk.Member) memberView {
	x := memberView{Who: personLink{Name: m.Name, UID: m.UID}, Broken: m.Broken, Off: m.Off, Gone: m.Gone}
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
			x.Who.URL = "#" + groupID("主機群組", snap.PosixName(snap.Posix[i]), name)
		}
	case attr == "uid":
		x.Who.UID = value
	}
	return x
}

func addURL(code string) string { return "/groups/" + code + "/add" }

type addView struct {
	frame
	Name    string
	Typed   string
	Error   string
	Members []memberView // 已經有的人
	Back    menuItem
}

// add 把很多人一次加進一個服務。先看對到的是哪些人，再按一次才做。
func (c *call) add() error {
	code, d, cfg := c.r.PathValue("code"), c.d, c.s.o.Config
	c.back = menuItem{Name: "回到群組", URL: "/groups#" + groupID("服務", "", cfg.Services.Prefix+code)}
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
	i := slices.IndexFunc(list, func(g desk.GroupList) bool { return g.Section == "服務" && g.CN == cfg.Services.Prefix+code })
	if i < 0 {
		return &desk.Error{Kind: desk.NotFound, Text: "沒有這個服務"}
	}

	name := cfg.ServiceName(code)
	view := &addView{frame: c.frame(words.Say("把人加進", name), "/groups"), Name: name, Typed: c.form("who"), Members: groupOf(b.Snap, cfg, list[i]).Members, Back: c.back}
	status := http.StatusOK
	if c.r.Method == http.MethodPost {
		typed := strings.FieldsFunc(view.Typed, func(r rune) bool { return strings.ContainsRune("\n\r,;，、；\t", r) })
		err := c.propose(&ask{target: code, home: c.back, look: true, build: func() (*desk.Plan, error) { return d.AddPeople(code, typed) }})
		if !desk.Is(err, desk.BadInput, desk.NotNow) { // 打的字要留著，改一個就好，不用整串重貼
			return err
		}
		e, _ := errors.AsType[*desk.Error](err)
		view.Error, status = e.Text, http.StatusUnprocessableEntity
	}
	c.s.write(c.w, status, "add", view)
	return nil
}
