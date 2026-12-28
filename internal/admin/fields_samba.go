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

var toSamba = menuItem{Name: "回到 Samba 網域和電腦", URL: "/samba"}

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
	v := &sambaView{frame: c.frame("Samba 網域和電腦", "/samba")}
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

// ofSamba 說這筆資料是不是在「Samba 網域和電腦」那一頁的，看完要回到那裡。
func ofSamba(entry string) bool {
	attr, name := dn.First(entry)
	return strings.EqualFold(attr, "sambaDomainName") || strings.EqualFold(attr, "uid") && strings.HasSuffix(name, "$")
}

// newDomain 是建立網域。
func (c *call) newDomain() error {
	c.back = toSamba
	if c.asked() {
		return c.answer()
	}
	d, name, sid := c.d, c.form("name"), c.form("sid")
	var wrong error
	if c.r.Method == http.MethodPost {
		wrong = c.propose(&ask{target: name, on: "/samba", home: menuItem{Name: "設它的密碼規則", URL: entryURL(d.DomainDN(name))}, build: func() (*desk.Plan, error) { return d.CreateDomain(name, sid) }})
		if !desk.Is(wrong, desk.BadInput) {
			return wrong
		}
	} else {
		var err error
		if name, sid, err = d.DomainForm(); err != nil {
			return err
		}
	}
	return c.smallForm(&smallForm{frame: c.frame("建立 Samba 網域", "/samba"), Action: "/samba/domain", Button: "看看會做什麼", Fields: []field{
		{Name: "name", Label: "名稱", Value: name, Mono: true, Need: true, Hint: "只有檔案伺服器的話，要寫那一台的名稱 (netbios name)，不是 workgroup"},
		{Name: "sid", Label: "SID", Value: sid, Mono: true, Need: true, Hint: "以前有過這個網域的話，要填原本的，不然給過的檔案權限都不算了"},
	}}, wrong)
}

func (c *call) deleteDomain() error {
	d, entry := c.d, c.r.URL.Query().Get("dn")
	c.back = toSamba
	return c.act(&ask{target: desk.RawName(entry), danger: true, on: "/samba", home: c.back, build: func() (*desk.Plan, error) { return d.DeleteDomain(entry) }})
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
	c.back = toSamba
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
		err := c.propose(&ask{target: h.Name, on: "/samba", home: toSamba, build: func() (*desk.Plan, error) { return d.CreateHost(h) }})
		if !desk.Is(err, desk.BadInput) {
			return err
		}
		code = http.StatusUnprocessableEntity
		wrong, _ = errors.AsType[*desk.Error](err)
	}
	v := &newHostView{frame: c.frame("加一台電腦", "/samba"), Back: c.back,
		Name:  field{Name: "name", Label: "電腦名稱", Value: h.Name, Mono: true, Need: true, Hint: "和 Windows 上的一樣，不用打最後的 $"},
		About: field{Name: "about", Label: "說明", Value: h.About, Hint: "可以不填"},
		Home:  field{Name: "home", Label: "家目錄", Value: h.Home, Mono: true, Need: true, Hint: "電腦用不到，但是 LDAP 一定要有，平常寫 /dev/null"},
		Place: chooseOf("place", "放在哪裡", h.Place, form.Places), Group: chooseOf("group", "主要群組", h.Group, form.Groups),
	}
	if wrong != nil {
		for name, at := range map[string]*string{"name": &v.Name.Error, "about": &v.About.Error, "home": &v.Home.Error, "place": &v.Place.Error, "group": &v.Group.Error} {
			if name == wrong.Field {
				*at = wrong.Text
			}
		}
	}
	c.s.write(c.w, code, "host", v)
	return nil
}

func (c *call) deleteHost() error {
	d, entry := c.d, c.r.URL.Query().Get("dn")
	c.back = toSamba
	return c.act(&ask{target: desk.RawName(entry), danger: true, on: "/samba", home: c.back, build: func() (*desk.Plan, error) { return d.DeleteHost(entry) }})
}
