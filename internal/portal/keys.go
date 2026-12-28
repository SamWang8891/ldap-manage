package portal

import (
	"cmp"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"time"

	"ldapdesk/internal/directory"
	"ldapdesk/internal/dn"
	"ldapdesk/internal/sshkey"
	"ldapdesk/internal/words"
)

var full = fmt.Sprintf("最多放 %d 把，已經滿了。要加新的，先刪掉不用的", sshkey.MaxPerPerson)

// key 是清單上的一把。看不懂的不顯示內容，因為可能是別的程式放錯的私鑰。
type key struct {
	ID      string // 刪除的時候用它找，不用把內容放進頁面
	Name    string // 註解，沒有的話就是指紋
	Bare    bool   // 沒有註解
	Detail  string
	Problem string // 為什麼建議刪除
	Leaked  bool   // 剛剛貼的私鑰就是這一把
	print   string // 指紋
}

func keyOf(k sshkey.Key) key {
	kind := strings.TrimPrefix(k.Type, "ssh-")
	if kind == "rsa" && k.Bits > 0 { // 只有 RSA 有長有短
		kind = fmt.Sprintf("rsa %d", k.Bits)
	}
	x := key{ID: k.ID(), Name: k.Comment, Detail: strings.TrimSpace(kind + " " + k.Fingerprint), Problem: k.Problem, print: k.Fingerprint}
	if x.Name == "" {
		x.Name, x.Bare, x.Detail = x.Detail, x.Detail != "", ""
	}
	x.Name = cmp.Or(x.Name, "看不懂的內容")
	return x
}

// keysOf 是他的每一把，LDAP 裡有幾個值就有幾個。
func keysOf(e *directory.Entry) []key {
	var out []key
	for _, v := range e.All("sshPublicKey") {
		out = append(out, keyOf(sshkey.Read(v)))
	}
	return out
}

type keysPage struct {
	page
	Note    note
	Keys    []key
	Key     field
	Called  field  // 他自己取的名字
	Open    bool   // 新增一把的表單要打開。平常是關著的，不知道這是什麼的人才不會看到空的格子
	Private bool   // 貼到私鑰了
	leaked  string // 是清單裡的這一把，指紋
	Full    string // 放滿了
	Idle    string // 多久沒動會登出
}

func (s *Site) listKeys(w http.ResponseWriter, r *http.Request, p *person, e *directory.Entry) {
	s.showKeys(w, r, http.StatusOK, p, e, keysPage{}, nil)
}

func (s *Site) showKeys(w http.ResponseWriter, r *http.Request, code int, p *person, e *directory.Entry, x keysPage, wrong map[string]string) {
	x.page = s.mine(r, p, e)
	x.Note, p.note = p.note, note{}
	x.Status, x.Open = x.Note.Text, len(wrong) > 0
	if code != http.StatusOK {
		x.Status = failed
	}
	fields := mark(wrong, field{Name: "key", Value: x.Key.Value}, field{Name: "called", Value: x.Called.Value})
	x.Key, x.Called = fields[0], fields[1]
	x.Idle = words.Minutes(time.Duration(s.cfg.Web.Portal.IdleMinutes) * time.Minute)
	x.Keys = keysOf(e)
	if len(x.Keys) >= sshkey.MaxPerPerson {
		x.Full = full
	}
	for i := range x.Keys {
		x.Keys[i].Leaked = x.leaked != "" && x.Keys[i].print == x.leaked
	}
	s.show(w, r, code, "keys", x)
}

func keysHome(w http.ResponseWriter, r *http.Request) {
	http.Redirect(w, r, keysTab, http.StatusSeeOther)
}

func (s *Site) addKey(w http.ResponseWriter, r *http.Request, p *person, e *directory.Entry) {
	typed, called := r.PostForm.Get("key"), r.PostForm.Get("called")
	refuse := func(code int, where string, err error) {
		x := keysPage{Called: field{Value: called}}
		text := err.Error()
		if x.Private = errors.Is(err, sshkey.ErrPrivateKey); x.Private {
			x.Called.Value = ""
			private := typed
			if where == "called" { // 貼錯格了
				private = called
			}
			text, x.leaked = leaked(private, e)
			where = "key" // 只有一個地方說這麼大聲
		} else if sshkey.CanShow(typed) {
			x.Key.Value = typed // 讓他看到自己貼了什麼
		}
		s.showKeys(w, r, code, p, e, x, map[string]string{where: text})
	}
	have := e.All("sshPublicKey")
	k, err := sshkey.Parse(typed)
	where := "key"
	if err == nil {
		if k, err = k.Named(called); err != nil {
			where = "called"
		}
	}
	switch {
	case err != nil:
	case slices.ContainsFunc(have, func(v string) bool { return k.Same(sshkey.Read(v)) }):
		err = errors.New("這把已經在清單裡了")
	case len(have) >= sshkey.MaxPerPerson:
		err = errors.New(full)
	}
	if err != nil {
		refuse(http.StatusUnprocessableEntity, where, err)
		return
	}

	s.adding.Lock()
	defer s.adding.Unlock()
	taken, err := s.taken(p, k)
	switch {
	case err != nil && !p.conn.Alive():
		s.leave(w, r, "cut-post")
		return
	case directory.Is(err, directory.TooMany): // 再試也一樣，不能說是連不到
		s.logFor(r, p.uid, p.org).Error("新增 SSH key 失敗", "key", k.Fingerprint, "reason", err)
		refuse(http.StatusServiceUnavailable, where, errors.New(words.Say("還沒有加進去。人太多，查不完有沒有別人在用這一把。這不是你的問題，請告訴", s.cfg.Labels.Admin)))
		return
	case err != nil: // 不能確定就不要加
		s.logFor(r, p.uid, p.org).Error("新增 SSH key 失敗", "key", k.Fingerprint, "reason", err, "cause", cause(err))
		refuse(http.StatusServiceUnavailable, where, errors.New("還沒有加進去。"+s.down()))
		return
	case taken:
		refuse(http.StatusUnprocessableEntity, where, errors.New("這把已經有別的帳號在用，不能再加。請重新產生一把"))
		return
	}
	mods := []directory.Mod{directory.Add("sshPublicKey", k.Stored)}
	if !slices.ContainsFunc(e.All("objectClass"), func(c string) bool { return strings.EqualFold(c, "ldapPublicKey") }) {
		mods = append(mods, directory.Add("objectClass", "ldapPublicKey")) // 沒有這個就不能放 key
	}
	if err := s.writeKey(w, r, p, k, true, mods...); err != nil {
		refuse(http.StatusForbidden, where, err)
	}
}

// leaked 是貼到私鑰的時候要說的。清單裡有同一把的話，那一把還能登入每一台主機，要說是哪一把，光做一把新的沒有用。
func leaked(private string, e *directory.Entry) (text, print string) {
	const begin, end = "這是私鑰，不能給任何人！這把已經不安全了，請不要再用。", "重新做一把，再貼新的 .pub 檔的內容。"
	mine := keysOf(e)
	if k, ok := sshkey.PublicOf(private); ok {
		for _, x := range mine {
			if x.print == k.Fingerprint {
				return begin + "它就是清單裡的「" + x.Name + "」，請先把它刪掉，" + end, x.print
			}
		}
	}
	if len(mine) > 0 {
		return begin + "上面的清單裡如果有這一把，也要刪掉。" + end, ""
	}
	return begin + end, ""
}

// taken 說別人是不是已經有這把。註解不一樣也算同一把，LDAP 不會這樣比，所以全部讀回來自己看。
func (s *Site) taken(p *person, k sshkey.Key) (bool, error) {
	all, err := p.conn.Search(s.cfg.LDAP.Base, directory.Sub, "(sshPublicKey=*)", "sshPublicKey")
	return slices.ContainsFunc(all, func(e *directory.Entry) bool {
		return !dn.Equal(e.DN, p.conn.DN()) &&
			slices.ContainsFunc(e.All("sshPublicKey"), func(v string) bool { return k.Same(sshkey.Read(v)) })
	}), err
}

// writeKey 加或刪一把，再讀回來看，add 是做完之後應該要有還是沒有。只相信讀回來的：
// 沒有錯誤不代表寫進去了，沒等到回答也不代表沒寫。沒成功會回傳原因，由呼叫的人顯示，其他的這裡就回答了。
func (s *Site) writeKey(w http.ResponseWriter, r *http.Request, p *person, k sshkey.Key, add bool, mods ...directory.Mod) error {
	what, done := "刪除 SSH key", "SSH key 刪掉了："
	more := words.Say("用它開著的連線不會斷，登入過的主機也可能還會讓它再進去一陣子。這把 key 被別人拿到的話，請馬上告訴", s.cfg.Labels.Admin) + "。"
	if add {
		what, done = "新增 SSH key", "SSH key 新增好了："
		more = "通常馬上就能用。主機不讓你進去的話，它可能還記著舊的清單，過一陣子再試。"
	}
	log := s.logFor(r, p.uid, p.org).With("key", k.Fingerprint)
	err := p.conn.Modify(p.conn.DN(), mods...)
	e, unread := s.look(p)
	if unread != nil {
		log.Error(words.Say("不知道"+what, "有沒有成功"), "reason", unread, "cause", cause(unread))
		reason := "key-maybe"
		if errors.Is(unread, errChanged) { // 剛好在這時候被停用，或密碼被別人換掉
			reason = "changed"
		}
		s.leave(w, r, reason)
		return nil
	}
	if slices.Contains(e.All("sshPublicKey"), k.Stored) == add {
		log.Info(what)
		p.note = note{Text: done + keyOf(k).Name, More: more}
		keysHome(w, r)
		return nil
	}
	log.Error(words.Say(what, "失敗"), "reason", err, "cause", cause(err))
	if err == nil || directory.Is(err, directory.Already) { // 有人同時改了他的資料
		return errors.New("沒有成功，請再試一次")
	}
	return err
}

type deletePage struct {
	page
	Problem string
	Key     key
	Twin    bool   // 還有一把叫一樣的名字
	Admin   string // 電腦掉了要告訴誰
}

// find 找他要刪的那一把。不在了就回清單，不算錯，因為他要的就是這樣。
func (s *Site) find(w http.ResponseWriter, r *http.Request, p *person, e *directory.Entry) (sshkey.Key, bool) {
	id := r.FormValue("id")
	for _, v := range e.All("sshPublicKey") {
		if k := sshkey.Read(v); k.ID() == id {
			return k, true
		}
	}
	if id != "" {
		p.note = note{Text: "這把 SSH key 已經不在了"}
	}
	keysHome(w, r)
	return sshkey.Key{}, false
}

// askDelete 再問一次。刪掉之後看不出來原本是哪一把，按錯了找不回來。
func (s *Site) askDelete(w http.ResponseWriter, r *http.Request, p *person, e *directory.Entry) {
	if k, ok := s.find(w, r, p, e); ok {
		s.showDelete(w, r, http.StatusOK, p, e, deletePage{Key: keyOf(k)})
	}
}

func (s *Site) deleteKey(w http.ResponseWriter, r *http.Request, p *person, e *directory.Entry) {
	k, ok := s.find(w, r, p, e)
	if !ok {
		return
	}
	// 只刪這一個值，不會動到別的地方剛剛加的
	if err := s.writeKey(w, r, p, k, false, directory.Delete("sshPublicKey", k.Stored)); err != nil {
		s.showDelete(w, r, http.StatusForbidden, p, e, deletePage{Key: keyOf(k), Problem: err.Error()})
	}
}

func (s *Site) showDelete(w http.ResponseWriter, r *http.Request, code int, p *person, e *directory.Entry, d deletePage) {
	d.page = s.mine(r, p, e)
	d.Admin = s.cfg.Labels.Admin
	d.Twin = d.Key.Detail != "" && slices.ContainsFunc(keysOf(e), func(x key) bool { return x.ID != d.Key.ID && x.Name == d.Key.Name })
	if d.Problem != "" {
		d.Status = failed
	}
	s.show(w, r, code, "delete", d)
}
