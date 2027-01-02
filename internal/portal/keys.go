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
	"ldapdesk/internal/lang"
	"ldapdesk/internal/sshkey"
	"ldapdesk/internal/words"
)

var errFull = lang.Err("已達上限%d 把，請先刪除不用的金鑰", "You've reached the limit of %d keys. Delete one you don't use first", sshkey.MaxPerPerson)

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

func (s *Site) keyOf(k sshkey.Key) key {
	kind := strings.TrimPrefix(k.Type, "ssh-")
	if kind == "rsa" && k.Bits > 0 { // 只有 RSA 有長有短
		kind = fmt.Sprintf("rsa %d", k.Bits)
	}
	x := key{ID: k.ID(), Name: k.Comment, Detail: strings.TrimSpace(kind + " " + k.Fingerprint), Problem: s.cfg.Err(k.Problem), print: k.Fingerprint}
	if x.Name == "" {
		x.Name, x.Bare, x.Detail = x.Detail, x.Detail != "", ""
	}
	x.Name = cmp.Or(x.Name, s.t("無法辨識的內容", "Unrecognized entry"))
	return x
}

// keysOf 是他的每一把，LDAP 裡有幾個值就有幾個。
func (s *Site) keysOf(e *directory.Entry) []key {
	var out []key
	for _, v := range e.All("sshPublicKey") {
		out = append(out, s.keyOf(sshkey.Read(v)))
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
		x.Status = s.failed()
	}
	fields := mark(wrong, field{Name: "key", Value: x.Key.Value}, field{Name: "called", Value: x.Called.Value})
	x.Key, x.Called = fields[0], fields[1]
	x.Idle = words.Minutes(s.cfg.Lang, time.Duration(s.cfg.Web.Portal.IdleMinutes)*time.Minute)
	x.Keys = s.keysOf(e)
	if len(x.Keys) >= sshkey.MaxPerPerson {
		x.Full = s.cfg.Err(errFull)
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
		x := keysPage{}
		if sshkey.CanShow(called) { // 也可能貼錯格了
			x.Called.Value = called
		}
		text := s.cfg.Err(err)
		if x.Private = errors.Is(err, sshkey.ErrPrivateKey); x.Private {
			x.Called.Value = ""
			private := typed
			if where == "called" { // 貼錯格了
				private = called
			}
			text, x.leaked = s.leaked(private, e)
			where = "key" // 只有一個地方說這麼大聲
		} else if sshkey.CanShow(typed) {
			x.Key.Value = typed // 讓他看到自己貼了什麼
		}
		s.showKeys(w, r, code, p, e, x, map[string]string{where: text})
	}
	have := e.All("sshPublicKey")
	k, err := sshkey.Parse(typed)
	where := "key"
	if !errors.Is(err, sshkey.ErrPrivateKey) && sshkey.IsPrivate(called) { // 公鑰也填錯的話，要先說的是這個
		err, where = sshkey.ErrPrivateKey, "called"
	}
	if err == nil && !sshkey.CanShow(called) { // 存下去就會顯示在清單上
		err, where = lang.Err("名稱過長，可能是金鑰的內容。請填寫電腦名稱，例如 work-laptop", "That name is too long and may be part of a key. Enter a computer name, such as work-laptop"), "called"
	}
	if err == nil {
		if k, err = k.Named(called); err != nil {
			where = "called"
		}
	}
	switch {
	case err != nil:
	case slices.ContainsFunc(have, func(v string) bool { return k.Same(sshkey.Read(v)) }):
		err = lang.Err("這把金鑰已在清單中", "This key is already in your list")
	case len(have) >= sshkey.MaxPerPerson:
		err = errFull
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
		s.logFor(r, p.uid, p.org).Error(lang.Default.T("新增 SSH 金鑰失敗", "Add SSH key failed"), "key", k.Fingerprint, "reason", err)
		refuse(http.StatusServiceUnavailable, where, lang.Err("金鑰未新增。使用者過多，無法確認其他帳號是否已使用這把金鑰，請聯絡%s",
			"Key not added. There are too many users to check whether another account has this key. Contact your %s", s.cfg.Labels.Admin))
		return
	case err != nil: // 不能確定就不要加
		s.logFor(r, p.uid, p.org).Error(lang.Default.T("新增 SSH 金鑰失敗", "Add SSH key failed"), "key", k.Fingerprint, "reason", err, "cause", cause(err))
		refuse(http.StatusServiceUnavailable, where, lang.Err("金鑰未新增。%s", "Key not added. %s", s.down()))
		return
	case taken:
		refuse(http.StatusUnprocessableEntity, where, lang.Err("其他帳號已使用這把金鑰，無法新增。請產生新的金鑰", "Another account already has this key. Create a new one"))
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
func (s *Site) leaked(private string, e *directory.Entry) (text, print string) {
	mine := s.keysOf(e)
	if k, ok := sshkey.PublicOf(private); ok {
		for _, x := range mine {
			if x.print == k.Fingerprint {
				return s.t("這是私鑰，不能提供給任何人。這把金鑰已不安全，就是清單中的「%s」。請先刪除，產生新的金鑰後貼上新的 .pub 檔內容",
					`This is a private key. Never share it. It's no longer safe, and it's the one named "%s" in your list. Delete it, create a new key, and paste the new .pub file`, x.Name), x.print
			}
		}
	}
	if len(mine) > 0 {
		return s.t("這是私鑰，不能提供給任何人。這把金鑰已不安全，若在清單中請一併刪除。請產生新的金鑰，再貼上新的 .pub 檔內容",
			"This is a private key. Never share it. It's no longer safe, so delete it if it's in your list. Create a new key and paste the new .pub file"), ""
	}
	return s.t("這是私鑰，不能提供給任何人。這把金鑰已不安全，請產生新的金鑰，再貼上新的 .pub 檔內容",
		"This is a private key. Never share it. It's no longer safe, so create a new key and paste the new .pub file"), ""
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
	what := lang.Text{ZH: "刪除 SSH 金鑰", EN: "Delete SSH key"} // 寫在 log 裡的
	done := note{Text: s.t("已刪除 SSH 金鑰：%s", "SSH key deleted: %s", s.keyOf(k).Name),
		More: s.t("現有連線不會中斷，主機也可能暫時仍接受這把金鑰。若金鑰外洩，請立即聯絡%s",
			"Open connections stay open, and hosts may accept this key for a little longer. If someone else has it, contact your %s right away", s.cfg.Labels.Admin)}
	if add {
		what = lang.Text{ZH: "新增 SSH 金鑰", EN: "Add SSH key"}
		done = note{Text: s.t("已新增 SSH 金鑰：%s", "SSH key added: %s", s.keyOf(k).Name),
			More: s.t("通常立即生效。無法登入主機時，請稍後重試", "It usually works right away. If a host doesn't accept it yet, try again later")}
	}
	log := s.logFor(r, p.uid, p.org).With("key", k.Fingerprint)
	err := p.conn.Modify(p.conn.DN(), mods...)
	e, unread := s.look(p)
	if unread != nil {
		log.Error(lang.Default.T("%s：結果不明", "%s: result unknown", what), "reason", unread, "cause", cause(unread))
		reason := "key-maybe"
		if errors.Is(unread, errChanged) { // 剛好在這時候被停用，或密碼被別人換掉
			reason = "changed"
		}
		s.leave(w, r, reason)
		return nil
	}
	if slices.Contains(e.All("sshPublicKey"), k.Stored) == add {
		log.Info(what.In(lang.Default))
		p.note = done
		keysHome(w, r)
		return nil
	}
	log.Error(lang.Default.T("%s失敗", "%s failed", what), "reason", err, "cause", cause(err))
	if err == nil || directory.Is(err, directory.Already) { // 有人同時改了他的資料
		return lang.Err("未變更，請重試", "Nothing was changed. Try again")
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
		p.note = note{Text: s.t("這把 SSH 金鑰已移除", "This SSH key is already gone")}
	}
	keysHome(w, r)
	return sshkey.Key{}, false
}

// askDelete 再問一次。刪掉之後看不出來原本是哪一把，按錯了找不回來。
func (s *Site) askDelete(w http.ResponseWriter, r *http.Request, p *person, e *directory.Entry) {
	if k, ok := s.find(w, r, p, e); ok {
		s.showDelete(w, r, http.StatusOK, p, e, deletePage{Key: s.keyOf(k)})
	}
}

func (s *Site) deleteKey(w http.ResponseWriter, r *http.Request, p *person, e *directory.Entry) {
	k, ok := s.find(w, r, p, e)
	if !ok {
		return
	}
	// 只刪這一個值，不會動到別的地方剛剛加的
	if err := s.writeKey(w, r, p, k, false, directory.Delete("sshPublicKey", k.Stored)); err != nil {
		s.showDelete(w, r, http.StatusForbidden, p, e, deletePage{Key: s.keyOf(k), Problem: s.cfg.Err(err)})
	}
}

func (s *Site) showDelete(w http.ResponseWriter, r *http.Request, code int, p *person, e *directory.Entry, d deletePage) {
	d.page = s.mine(r, p, e)
	d.Admin = s.cfg.Labels.Admin
	d.Twin = d.Key.Detail != "" && slices.ContainsFunc(s.keysOf(e), func(x key) bool { return x.ID != d.Key.ID && x.Name == d.Key.Name })
	if d.Problem != "" {
		d.Status = s.failed()
	}
	s.show(w, r, code, "delete", d)
}
