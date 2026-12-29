package admin

import (
	"errors"
	"net/http"
	"net/url"
	"strings"

	"ldapdesk/internal/desk"
	"ldapdesk/internal/dn"
	"ldapdesk/internal/fields"
)

func (c *call) toSamba() menuItem {
	return menuItem{Name: c.t("返回 Samba 網域", "Back to Samba domains"), URL: "/samba"}
}

type sambaView struct {
	frame
	Domains []domainView
	Hosts   []hostView
}

type domainView struct {
	desk.SambaDomain
	URL, Delete string // 不能刪的話 Delete 是空的
}

type hostView struct {
	desk.SambaHost
	URL, Delete string
}

// samba 是網域，和加入網域的電腦。
func (c *call) samba() error {
	page, err := c.d.Samba()
	if err != nil {
		return err
	}
	v := &sambaView{frame: c.frame(c.t("Samba 網域與電腦", "Samba domains and computers"), "/samba")}
	for _, x := range page.Domains {
		y := domainView{SambaDomain: x, URL: entryURL(x.DN)}
		if x.Why == "" {
			y.Delete = withQuery("/samba/domain/delete", url.Values{"dn": {x.DN}})
		}
		v.Domains = append(v.Domains, y)
	}
	for _, x := range page.Hosts {
		v.Hosts = append(v.Hosts, hostView{x, entryURL(x.DN), withQuery("/samba/host/delete", url.Values{"dn": {x.DN}})})
	}
	return c.show("samba", v)
}

// ofSamba 說這筆資料是不是在「Samba 網域與電腦」那一頁的，看完要回到那裡。
func ofSamba(entry string) bool {
	attr, name := dn.First(entry)
	return strings.EqualFold(attr, "sambaDomainName") || strings.EqualFold(attr, "uid") && strings.HasSuffix(name, "$")
}

// newDomain 是建立網域。
func (c *call) newDomain() error {
	c.back = c.toSamba()
	if c.asked() {
		return c.answer()
	}
	d, name, sid := c.d, c.form("name"), c.form("sid")
	var wrong error
	if c.r.Method == http.MethodPost {
		wrong = c.propose(&ask{target: name, on: "/samba", home: menuItem{Name: c.t("設定密碼規則", "Set password rules"), URL: entryURL(d.DomainDN(name))}, build: func(d *desk.Desk) (*desk.Plan, error) { return d.CreateDomain(name, sid) }})
		if !desk.Is(wrong, desk.BadInput) {
			return wrong
		}
	} else {
		var err error
		if name, sid, err = d.DomainForm(); err != nil {
			return err
		}
	}
	return c.smallForm(&smallForm{frame: c.frame(c.t("建立 Samba 網域", "Create Samba domain"), "/samba"), Action: "/samba/domain", Button: c.review(), Fields: []field{
		{Name: "name", Label: c.t("名稱", "Name"), Value: name, Mono: true, Need: true, Hint: c.t("獨立的檔案伺服器請填它的 netbios name，不是 workgroup", "For a standalone file server, use its netbios name, not the workgroup")},
		{Name: "sid", Label: "SID", Value: sid, Mono: true, Need: true, Hint: c.t("此網域曾經存在時請填原本的 SID，否則已授予的檔案權限會失效", "If this domain existed before, use its original SID, or existing file permissions stop working")},
	}}, wrong)
}

func (c *call) deleteDomain() error {
	entry := c.r.URL.Query().Get("dn")
	c.back = c.toSamba()
	return c.act(&ask{target: desk.RawName(entry), danger: true, on: "/samba", home: c.back, build: func(d *desk.Desk) (*desk.Plan, error) { return d.DeleteDomain(entry) }})
}

type newHostView struct {
	frame
	Name, About, Home field
	Place, Group      chooseView
	Back              menuItem
}

// chooseView 是一個下拉選單。
type chooseView struct {
	Name, Label, Value, Error string
	Options                   []option
}

func chooseOf(name, label, value string, list []fields.Name) chooseView {
	v := chooseView{Name: name, Label: label, Value: value}
	for _, x := range list {
		v.Options = append(v.Options, option{Value: x.ID, Name: x.Text, On: x.ID == value})
	}
	return v
}

// newHost 是加一台電腦。
func (c *call) newHost() error {
	c.back = c.toSamba()
	if c.asked() {
		return c.answer()
	}
	d := c.d
	form, err := d.HostForm()
	if err != nil {
		return err
	}
	h, code := form.NewHost, http.StatusOK
	var wrong *desk.Error
	if c.r.Method == http.MethodPost {
		h = desk.NewHost{Name: c.form("name"), About: c.form("about"), Place: c.form("place"), Group: c.form("group"), Home: c.form("home")}
		err := c.propose(&ask{target: h.Name, on: "/samba", home: c.toSamba(), build: func(d *desk.Desk) (*desk.Plan, error) { return d.CreateHost(h) }})
		if !desk.Is(err, desk.BadInput) {
			return err
		}
		code = http.StatusUnprocessableEntity
		wrong, _ = errors.AsType[*desk.Error](err)
	}
	v := &newHostView{frame: c.frame(c.t("新增電腦", "Add computer"), "/samba"), Back: c.back,
		Name:  field{Name: "name", Label: c.t("電腦名稱", "Computer name"), Value: h.Name, Mono: true, Need: true, Hint: c.t("與 Windows 上的名稱相同，不含結尾的 $", "Same as in Windows, without the trailing $")},
		About: field{Name: "about", Label: c.t("說明", "Description"), Value: h.About, Hint: c.optional()},
		Home:  field{Name: "home", Label: c.t("家目錄", "Home directory"), Value: h.Home, Mono: true, Need: true, Hint: c.t("LDAP 必填，電腦不會使用，通常填 /dev/null", "Required by LDAP but unused. Usually /dev/null")},
		Place: chooseOf("place", c.t("位置", "Location"), h.Place, form.Places), Group: chooseOf("group", c.t("主要群組", "Primary group"), h.Group, form.Groups),
	}
	if wrong != nil {
		for name, at := range map[string]*string{"name": &v.Name.Error, "about": &v.About.Error, "home": &v.Home.Error, "place": &v.Place.Error, "group": &v.Group.Error} {
			if name == wrong.Field {
				*at = c.err(wrong)
			}
		}
	}
	c.s.write(c.w, code, "host", v)
	return nil
}

func (c *call) deleteHost() error {
	entry := c.r.URL.Query().Get("dn")
	c.back = c.toSamba()
	return c.act(&ask{target: desk.RawName(entry), danger: true, on: "/samba", home: c.back, build: func(d *desk.Desk) (*desk.Plan, error) { return d.DeleteHost(entry) }})
}
