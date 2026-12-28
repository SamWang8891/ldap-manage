package desk

import (
	"cmp"
	"errors"
	"fmt"
	"slices"
	"strings"

	"ldapdesk/internal/directory"
	"ldapdesk/internal/fields"
)

// NewLine 是檔案裡的一行：要新增的一個人。
type NewLine struct {
	NewPerson
	Line int // 第幾行，要能照著找回去
}

// LineError 是一行裡的一個問題。
type LineError struct {
	Line  int
	Field string // org、sn、given_name、uid、services，不是哪一格的問題就是空的
	Text  string
}

// Made 是一次新增很多人的時候，建出來的一個。連結和要傳給他的話在 Report 裡，只給按按鈕的人看。
// Report 沒有 OK 的是只建了一半，要到他的頁面接著做。
type Made struct {
	Line      int
	UID, Name string
	Report    *Report
}

// CheckMany 檢查每一行。所有的問題一次說完，不要讓他改一個送一次。
func (d *Desk) CheckMany(list []NewLine) ([]LineError, error) {
	_, _, wrong, err := d.checkMany(list)
	return wrong, err
}

func (d *Desk) checkMany(list []NewLine) (*directory.Snapshot, []newcomer, []LineError, error) {
	s, err := d.load()
	if err != nil {
		return nil, nil, nil, err
	}
	look, err := d.whoHasMany()
	if err != nil {
		return nil, nil, nil, err
	}
	var people []newcomer
	var wrong []LineError
	seen := map[string]int{} // 帳號 → 第幾行
	for _, n := range list {
		x, errs := d.checkLine(s, n.NewPerson, look)
		for _, err := range errs {
			e, ok := errors.AsType[*Error](err)
			if !ok { // LDAP 的問題，不是這一行寫錯
				return nil, nil, nil, err
			}
			wrong = append(wrong, LineError{n.Line, e.Field, e.Text})
		}
		if x.uid != "" {
			if at, ok := seen[x.uid]; ok {
				wrong = append(wrong, LineError{n.Line, "uid", fmt.Sprintf("和第 %d 行的帳號一樣", at)})
			} else {
				seen[x.uid] = n.Line
			}
		}
		people = append(people, x)
	}
	return s, people, wrong, nil
}

// checkLine 檢查一個人的每一格。帳號可以用的時候 uid 才有值。
func (d *Desk) checkLine(s *directory.Snapshot, n NewPerson, look func(uid, address string) (same, lists []*directory.Entry, err error)) (x newcomer, wrong []error) {
	add := func(err error) {
		if err != nil {
			wrong = append(wrong, err)
		}
	}
	var err error
	x.sn, err = cleanName("sn", "姓", n.SN)
	add(err)
	x.given, err = cleanName("given_name", "名", n.GivenName)
	add(err)
	if x.org, err = d.mayCreate(n.Org); err != nil { // 帳號和服務要知道是哪個組織才能檢查
		if e, ok := errors.AsType[*Error](err); ok && e.Kind == NoRight {
			err = badInput("org", e.Text)
		}
		add(err)
		return x, wrong
	}
	x.uid, err = d.checkUID(x.org, n.UID, "", look)
	add(err)
	if x.codes, err = d.checkServices(s, d.rights.In(x.org.ID), n.Services); err != nil {
		if e, ok := errors.AsType[*Error](err); ok {
			err = badInput("services", e.Text)
		}
		add(err)
	}
	return x, wrong
}

// whoHasMany 和 whoHas 一樣，但是先全部讀回來。兩百個人一個一個問 LDAP 要等很久。
func (d *Desk) whoHasMany() (func(uid, address string) (same, lists []*directory.Entry, err error), error) {
	all, err := d.conn.Search(d.cfg.LDAP.Base, directory.Sub, "(|(uid=*)(cn=*)(mail=*))", "uid", "cn", "mail", "displayName", "description")
	if err != nil {
		return nil, err
	}
	lists, err := d.nameLists()
	if err != nil {
		return nil, err
	}
	names, mails := map[string][]*directory.Entry{}, map[string][]*directory.Entry{}
	for _, e := range all {
		for _, v := range slices.Concat(e.All("uid"), e.All("cn")) {
			names[strings.ToLower(v)] = append(names[strings.ToLower(v)], e)
		}
		for _, v := range e.All("mail") {
			mails[strings.ToLower(v)] = append(mails[strings.ToLower(v)], e)
		}
	}
	return func(uid, address string) ([]*directory.Entry, []*directory.Entry, error) {
		return slices.Concat(names[uid], mails[strings.ToLower(address)]), lists, nil
	}, nil
}

// CreateMany 一次新增很多人。每個人和單獨新增一樣：自己的連結、自己的操作紀錄，一個沒建成不影響別人。
func (d *Desk) CreateMany(list []NewLine) (*Plan, error) {
	return d.plan(func() (*Plan, error) {
		switch n := len(list); {
		case n == 0:
			return nil, badInput("file", "檔案裡沒有要新增的人")
		case n > MostAtOnce:
			return nil, badInput("file", fmt.Sprintf("一次最多 %d 位，檔案裡有 %d 位。分成幾個檔案，一個一個來", MostAtOnce, n))
		}
		s, people, wrong, err := d.checkMany(list)
		if err != nil {
			return nil, err
		}
		if len(wrong) > 0 { // 檢查過才會到這裡，是中間有人用掉了
			return nil, badInput("file", fmt.Sprintf("第 %d 行：%s", wrong[0].Line, wrong[0].Text))
		}
		p, c := &Plan{Button: fmt.Sprintf("建立 %d 個帳號", len(people)), nothing: "帳號都沒有建立"}, &crowd{of: fields.APerson}
		var made []Made
		for i, x := range people {
			c.steps = append(c.steps, d.oneOfMany(s, x, list[i].Line, &made))
		}
		n, used := c.count(len(people)), []string(nil)
		for _, x := range people {
			used = union(used, x.codes)
		}
		p.Title, p.done, p.notDone = "新增 "+n, n+"的帳號建好了", "沒有全部建好"
		p.notes = append([]string{expiredLink}, d.afterAdd(used)...)
		if err := d.heedMany(p, s, people); err != nil {
			return nil, err
		}
		p, err = c.fill(p)
		if err != nil {
			return nil, err
		}
		p.Will = append(p.Will, "每個人會有自己的連結，做完的那一頁可以一個一個複製，傳給他們設密碼")
		sum := p.after
		p.after = func(r *Report) {
			sum(r)
			r.Made = made
		}
		return p, nil
	})
}

// oneOfMany 是建其中一個人，自己就是一整個動作。
func (d *Desk) oneOfMany(s *directory.Snapshot, x newcomer, line int, made *[]Made) step {
	one := d.creating(s, x)
	services := "沒有服務"
	if len(x.codes) > 0 {
		services = d.serviceNames(x.codes)
	}
	return step{text: x.who() + "：" + x.org.Name + "，" + services, who: x.uid, soft: true, run: func() (State, string, error) {
		r := d.work(one)
		if r.Steps[0].State == Done { // 帳號已經有了，後面沒做完也要讓他找得到
			*made = append(*made, Made{line, x.uid, x.who(), r})
		}
		switch {
		case r.OK():
			return Done, "", nil
		case r.Nothing:
			return Failed, "", r.Err
		}
		return Failed, "", partly{fmt.Errorf("%s：%w。%s", cmp.Or(one.notDone, r.Title), r.Err, strings.Join(r.Notes, "。"))}
	}}
}

// heedMany 是按之前要先看的：可能是同一個人、帳號以前是別人的、什麼都不能用的。
func (d *Desk) heedMany(p *Plan, s *directory.Snapshot, people []newcomer) error {
	var none, same, used []string
	first := map[string]string{} // 姓名 → 檔案裡第一個叫這個名字的
	for _, x := range people {
		if len(x.codes) == 0 {
			none = append(none, x.who())
		}
		twins := d.sameName(s, x.name())
		if other := first[x.name()]; other != "" {
			twins = append(twins, other)
		} else {
			first[x.name()] = x.uid
		}
		if len(twins) > 0 {
			same = append(same, say(x.who(), "和", strings.Join(twins, "、")))
		}
		before, err := d.usedBefore(x.org, x.uid)
		if err != nil {
			return err
		}
		if before != "" {
			used = append(used, x.who()+"："+before)
		}
	}
	if len(same) > 0 {
		p.heed("這幾位同名，先確認不是同一個人：" + strings.Join(same, "；"))
	}
	if len(none) > 0 {
		p.heed("還沒有任何服務，設好密碼也進不去任何地方：" + strings.Join(none, "、"))
	}
	for _, s := range used {
		p.heed(s)
	}
	return nil
}
