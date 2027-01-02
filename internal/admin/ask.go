package admin

import (
	"cmp"
	"crypto/rand"
	"errors"
	"net/http"
	"slices"
	"sync"
	"time"

	"ldapdesk/internal/desk"
	"ldapdesk/internal/directory"
	"ldapdesk/internal/lang"
	"ldapdesk/internal/scope"
	"ldapdesk/internal/secret"
)

// 會改東西的都分兩步：先給人看會發生什麼事，再按一次才做。
//
//	GET  網址          記下他要做什麼，換到 網址?id=…
//	GET  網址?id=…     還沒按：會做什麼。按過了：做完的結果
//	POST 網址?id=…     做，再回到同一個網址看結果
//
// 結果跟著 id 留在 session 裡，所以重新整理、回上一頁、按兩次看到的都是同一份，不會再做一次。
//
// 做了沒有壞處的 (desk.Plan 的 Light)，在他的頁面上按一下就做，做完回他的頁面，結果寫在最上面：網址?did=…

// ask 是一次確認。
type ask struct {
	id      string
	path    string                               // 在哪個網址問的
	target  string                               // 對誰做，log 裡寫的
	on      string                               // 選單裡的哪一個，空的是使用者
	home    menuItem                             // 做完回到哪裡。空的是回 target 的頁面
	danger  bool                                 // 按鈕用警示色
	build   func(*desk.Desk) (*desk.Plan, error) // 給它的是現在這個請求的，換了語言，下一次就用新的語言說
	form    *newForm                             // 新增使用者填了什麼，回去改的時候要放回去。其他動作是 nil
	edit    *desk.EntryEdit                      // 在「所有屬性」那一頁改了什麼，也要放回去
	scope   *scope.Scope                         // 服務帳號的範圍勾了什麼
	scopeOf string                               // 勾的時候那個帳號是什麼樣子 (desk.ServiceAccount 的 Seen)
	typed   map[string]string                    // 有服務密碼的表單填了什麼，不含密碼，回去改的時候要放回去。其他動作是 nil
	bulk    *desk.Bulk                           // 表格裡勾了哪些、要改成什麼
	file    *peopleFile                          // 一次新增很多人的檔案
	draft   *desk.Draft                          // 在樹上新增一筆，填了什麼
	look    bool                                 // 沒有壞處的也要先看一頁，例如貼了一串名字，要看對到的是誰

	mu      sync.Mutex    // 下面這些和 build。做的時候一直鎖著，同時按兩次的話，第二個等第一個做完，看同一份結果
	given   secret.String // 剛給服務帳號的密碼，結果那一頁顯示一次就丟掉
	until   time.Time     // given 最晚留到什麼時候
	shown   *desk.Plan    // 最後一次給他看的，還沒看過是 nil
	changed bool          // 按下去的時候已經和看過的不一樣了，要再看一次
	option  bool          // 勾了 desk.Plan 的 Option，再看一次的時候要還在
	report  *desk.Report
	when    time.Time // 什麼時候做的
}

// keep 是一個人最多記幾個。
const keep = 20

// secretAge 是服務密碼最多在記憶體裡放多久：還沒按下去的，和做完沒有人看的。
const secretAge = 10 * time.Minute

// forget 丟掉服務密碼，和記著它的 build、shown。要先鎖好 mu。沒有密碼的動作不用丟，重試還要用。
func (a *ask) forget() {
	if a.typed != nil {
		a.given, a.shown, a.build = secret.String{}, nil, func(*desk.Desk) (*desk.Plan, error) { return nil, errGone }
	}
}

// forgetLater 從現在起算 secretAge 之後丟掉。做完的時候重新算，不然剛好快到時間才按的話，產生的密碼他還沒看到就不見了。
// a 還沒給別人用，或已經鎖好 mu。
func (a *ask) forgetLater() {
	a.until = time.Now().Add(secretAge)
	time.AfterFunc(secretAge, func() {
		a.mu.Lock()
		defer a.mu.Unlock()
		if !time.Now().Before(a.until) {
			a.forget()
		}
	})
}

// drop 是回去改表單，這一個不做了。做完的那一頁還要顯示一次密碼，不能丟。
func (a *ask) drop() {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.report == nil {
		a.forget()
	}
}

func (v *visitor) add(a *ask) {
	v.mu.Lock()
	defer v.mu.Unlock()
	v.waiting = newest(append(v.waiting, a))
}

// press 記下這個按過了。和還沒按的分開留，不然新增使用者一邊打字一邊產生的，會把做完的結果擠掉。
func (v *visitor) press(a *ask) {
	v.mu.Lock()
	defer v.mu.Unlock()
	if i := slices.Index(v.waiting, a); i >= 0 {
		v.waiting = slices.Delete(v.waiting, i, i+1)
		v.pressed = newest(append(v.pressed, a))
	}
}

func newest(list []*ask) []*ask { return slices.Delete(list, 0, max(0, len(list)-keep)) }

func (v *visitor) find(path, id string) *ask {
	v.mu.Lock()
	defer v.mu.Unlock()
	for _, a := range slices.Concat(v.waiting, v.pressed) {
		if a.id == id && a.path == path {
			return a
		}
	}
	return nil
}

// did 是在他的頁面上按一下就做完的結果，和按的是哪個按鈕。
func (v *visitor) did(uid, id string) (r *desk.Report, button string) {
	v.mu.Lock()
	i := slices.IndexFunc(v.pressed, func(a *ask) bool {
		return id != "" && a.id == id && a.target == uid && a.home.URL == "" && a.form == nil
	})
	if i < 0 {
		v.mu.Unlock()
		return nil, ""
	}
	a := v.pressed[i]
	v.mu.Unlock()
	a.mu.Lock() // 正在做的話等它做完
	defer a.mu.Unlock()
	if a.shown != nil {
		button = a.shown.Button
	}
	return a.report, button
}

// asked 說這個請求是不是已經問過的：看確認頁、按下去、看結果、再試一次。
func (c *call) asked() bool {
	q := c.r.URL.Query()
	return q.Has("id") || q.Has("again") || q.Has("undo")
}

// propose 記下他要做什麼，再帶他到確認頁。現在就做不了的話回傳原因。
// 沒有壞處、也沒有要先知道的事，按了按鈕就直接做。用 GET 打開的不行，那可能只是瀏覽器先幫他載入。
func (c *call) propose(a *ask) error {
	p, err := a.build(c.d)
	if err != nil {
		return err
	}
	a.id, a.path = rand.Text(), c.r.URL.Path
	now := c.r.Method == http.MethodPost && p.Light && len(p.Warn) == 0 && !a.look
	if now {
		a.shown = p
	}
	if a.typed != nil {
		a.forgetLater()
	}
	c.v.add(a)
	if now {
		if err := c.do(a, p.Seen()); err != nil {
			return err
		}
		if a.report != nil && a.report.OK() && a.home.URL == "" {
			return c.redirect(c.didURL(a))
		}
	}
	q := c.r.URL.Query()
	q.Del("again")
	q.Del("undo")
	q.Del("uid")
	q.Set("id", a.id)
	return c.redirect(withQuery(c.r.URL.EscapedPath(), q))
}

// didURL 是他的頁面，最上面有這次的結果。
func (c *call) didURL(a *ask) string { return c.along(personURL(a.target) + "?did=" + a.id + "#did") }

// tell 是什麼都沒有做，回他的頁面說為什麼。
func (c *call) tell(why error) error {
	r := &desk.Report{Title: c.err(why), Nothing: true}
	if e, ok := errors.AsType[*desk.Error](why); c.r.Method == http.MethodPost && !(ok && e.Same) { // 只是打開來看的，本來就不會改到什麼
		r.Notes = []string{c.t("未變更", "Nothing was changed")}
	}
	a := &ask{id: rand.Text(), target: c.whom, report: r}
	c.v.add(a)
	c.v.press(a)
	return c.redirect(c.didURL(a))
}

// answer 處理 asked 的請求。
func (c *call) answer() error {
	q := c.r.URL.Query()
	if q.Has("undo") {
		a := c.v.find(c.r.URL.Path, q.Get("undo"))
		if a == nil {
			return errGone
		}
		a.mu.Lock()
		r := a.report
		a.mu.Unlock()
		if r == nil || r.Undo == nil {
			return errGone
		}
		return c.propose(&ask{target: a.target, on: a.on, home: a.home, build: func(*desk.Desk) (*desk.Plan, error) { return r.Undo() }})
	}
	if q.Has("again") {
		a := c.v.find(c.r.URL.Path, q.Get("again"))
		if a == nil || a.typed != nil { // 有服務密碼的要回表單再打一次
			return errGone
		}
		c.back = c.backTo(a)
		a.mu.Lock() // 可能剛好有人在按，等他做完
		again := &ask{target: a.target, on: a.on, home: a.home, danger: a.danger, build: a.build, form: a.form, edit: a.edit, scope: a.scope, scopeOf: a.scopeOf, bulk: a.bulk, file: a.file, draft: a.draft, look: a.look, option: a.option}
		a.mu.Unlock()
		if again.build == nil { // 只是寫著為什麼沒有做的那種
			return errGone
		}
		return c.propose(again)
	}
	a := c.v.find(c.r.URL.Path, q.Get("id"))
	if a == nil {
		return errGone
	}
	c.back = c.backTo(a)
	if c.r.Method == http.MethodPost {
		if v := c.mistyped(a); v != nil {
			c.s.write(c.w, http.StatusUnprocessableEntity, "confirm", v)
			return nil
		}
		if err := c.do(a, c.form("seen")); err != nil {
			return err
		}
		return c.redirect(c.r.URL.RequestURI())
	}

	a.mu.Lock()
	defer a.mu.Unlock()
	if a.report != nil {
		// 做到一半斷線的話，這裡也讀不到 LDAP，但是結果還是要給他看
		b, err := c.d.Load()
		if desk.Is(err, desk.Over) {
			return err
		}
		if a.file != nil && len(a.report.Made) > 0 {
			return c.show("import_done", c.importDone(a))
		}
		return c.show("report", c.reportView(a, b))
	}
	p, err := a.build(c.d)
	if err != nil {
		return err
	}
	v := c.confirmView(a, p)
	a.shown, a.changed = p, false
	return c.show("confirm", v)
}

// backTo 是不做的話回到哪裡。新增使用者要回到填好的表單。
func (c *call) backTo(a *ask) menuItem {
	back := menuItem{Name: c.t("返回編輯", "Back to editing")}
	switch {
	case a.edit != nil || a.scope != nil:
		back.URL = withParam(a.home.URL, "back", a.id)
	case a.typed != nil:
		back.URL = c.formOf(a)
	case a.bulk != nil && a.bulk.Field != "":
		back.URL = withParam(a.path+"?"+queryOf(a.home.URL), "pick", a.id)
	case a.draft != nil:
		back.URL = withParam(draftURL(*a.draft), "back", a.id)
	case a.form != nil:
		back.URL = "/people/new?back=" + a.id
	case a.file != nil:
		back.URL = "/import?back=" + a.id
	default:
		return c.back
	}
	return back
}

// do 是按下去了。seen 是他按的那一頁的代號 (desk.Plan 的 Seen)。
func (c *call) do(a *ask, seen string) error {
	c.v.press(a)
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.report != nil {
		return nil
	}
	a.option = c.form("option") != ""
	p, err := a.build(c.d)
	if err != nil {
		return err
	}
	if a.shown == nil {
		return nil
	}
	// 看過之後情況變了，要做的已經不是同一件事：看到「完成停用」，但是別人先把他恢復了。先給他看。
	// 同一頁在別的分頁又打開過的話，shown 是那一頁的，他按的這一頁可能少了幾件
	if a.changed = p.Button != a.shown.Button || seen != a.shown.Seen(); a.changed {
		return nil
	}
	a.shown.Choose(a.option)
	r := a.shown.Run()
	switch { // 這兩種都是什麼都還沒做
	case desk.Is(r.Err, desk.Over):
		return r.Err
	case desk.Is(r.Err, desk.Changed):
		a.changed = true
		return nil
	}
	c.finish(a, p.Button, r)
	given := a.given
	a.forget()
	if r.OK() { // 結果那一頁還要顯示一次
		a.given = given
		if a.typed != nil {
			a.forgetLater()
		}
	}
	return nil
}

// finish 記下結果，之後看的都是這一份。button 是他按的按鈕。
func (c *call) finish(a *ask, button string, r *desk.Report) {
	a.report, a.when = r, c.now()
	log := c.s.o.Log.With("who", c.d.UID(), "target", a.target, "ip", c.ip())
	if r.OK() {
		log.Info(button, "result", "ok")
	} else {
		log.Warn(button, "result", r.Err.Error())
	}
}

type confirmView struct {
	frame
	Changed bool // 看過之後有人改過，這是新的
	Will    []string
	Warn    [][]bit
	Option  string // 可以另外勾的一件事，沒有是空的
	Chosen  bool
	Type    *field // 要先打一次帳號之類的才能按，不用打是 nil
	Button  string
	Danger  bool
	Action  string // 按下去送到哪裡
	Seen    string // 這一頁的代號，按下去的時候一起送回來
	Note    string
	Back    menuItem
}

func (c *call) confirmView(a *ask, p *desk.Plan) *confirmView {
	v := &confirmView{
		frame: c.frame(p.Title, cmp.Or(a.on, "/people")), Changed: a.changed, Will: p.Will, Warn: c.s.texts(p.Warn),
		Option: p.Option, Chosen: a.option, Button: p.Button, Danger: a.danger, Action: c.r.URL.RequestURI(), Seen: p.Seen(), Back: c.back,
	}
	if p.Type != "" {
		v.Type = &field{Name: "typed", Label: c.t("輸入「%s」以確認", `Type "%s" to confirm`, p.Type), Mono: true, Need: true}
	}
	if a.form != nil && c.d.Rights().Admin { // 別人不知道這些是什麼，看了只會以為還要做什麼
		v.Note = c.t("uidNumber、sambaSID 與主要群組會自動設定", "uidNumber, sambaSID, and the primary group are set automatically")
	}
	if a.file != nil {
		v.Note = c.then(c.skipping(a.file), c.unusedText(a.file))
		v.Warn = append(c.s.texts(a.file.byCode), v.Warn...)
	}
	return v
}

type reportView struct {
	frame
	Err     []bit
	Nothing bool   // 什麼都沒有改，再試一次也一樣
	Again   string // 再試一次的網址，都好了就是空的
	Steps   []stepView
	Fine    string // 每一步都做好了的時候，收起來的那一行
	Send    *sendView
	Fill    []settingView // 要填進那個服務的設定
	Once    bool          // 裡面有密碼，只顯示這一次
	Undo    string        // 改回剛剛的設定，送到哪裡。不能的話是空的
	Notes   [][]bit
	Copy    *copyView // 可以整段傳給別人的提醒
	Left    []string
	Leader  string // 剩下的要請誰做
	Back    menuItem
	Create  bool   // 剛新增完，給他「再新增一位」
	Fields  string // 剛建好的人的所有屬性，只給系統管理員
}

type stepView struct {
	Text, State, Note string
	Bad, Weak         bool
}

// sendView 是要傳給他的話，裡面有密碼連結。只有這裡會寫出來。
type sendView struct {
	Who         string // 高子晴 (zq.kao)
	Title       string // 「傳送訊息給高子晴 (zq.kao)」
	Label, Copy string // 那一格的名稱、複製整格的按鈕
	Text, Link  string
	Until       string // 連結什麼時候過期
}

// reportView 的 b 是現在的資料，斷線的話是 nil。
func (c *call) reportView(a *ask, b *desk.Board) *reportView {
	r, leader := a.report, c.t("需由%s處理", "Left for your %s", c.s.o.Config.Labels.Admin)
	if c.d.Rights().Admin { // 他自己就是
		leader = c.t("待處理", "Needs attention")
	}
	v := &reportView{
		frame: c.frame(r.Title, cmp.Or(a.on, "/people")), Nothing: r.Nothing && desk.Is(r.Err, desk.NotNow), Steps: c.stepsOf(r), Notes: c.s.texts(r.Notes[len(r.Fill):]),
		Left: r.Left, Leader: leader, Back: a.home, Create: a.form != nil,
		Copy: c.copyView("notes-text", r.Copy),
	}
	name, who := a.target, a.target // 讀不到 LDAP 的話不知道姓名
	if b != nil && a.home.URL == "" {
		if p := b.Snap.Person(a.target); p != nil {
			name, who = p.Name(), fullName(p)
		}
	}
	switch {
	case a.home.URL != "":
	case a.form != nil && (len(r.Steps) == 0 || r.Steps[0].State != desk.Done): // 帳號沒有建出來，沒有他的頁面可以看
		v.Back = c.back
	case a.form == nil && b != nil && b.Snap.Person(a.target) == nil: // 剛刪掉
		v.Back = c.s.toList()
	default:
		v.Back = menuItem{Name: c.t("返回%s", "Back to %s", name), URL: c.along(personURL(a.target))}
		if a.form != nil && c.d.Rights().Admin {
			v.Fields = personURL(a.target) + "/fields"
		}
	}
	if r.OK() && len(r.Steps) > 1 && a.home.URL == "" { // 一次加很多人的，要看得到每一個
		v.Fine = c.t("%d 個步驟已完成", lang.N(len(r.Steps), "%d step completed", "%d steps completed"), len(r.Steps))
	}
	if a.home.URL != "" {
		v.Back = a.home
	}
	if a.file != nil { // 一個人都沒有建出來，檔案還在，改一改就可以再送
		v.Back = c.back
	}
	if r.Err != nil {
		q := c.r.URL.Query()
		q.Del("id")
		q.Set("again", a.id)
		if a.form != nil {
			q.Set("uid", a.target) // 斷線的話要重新登入，那時候 again 已經沒有用了，還要知道剛剛在建誰
		}
		v.Err, v.Again = c.s.text(c.err(r.Err)), withQuery(c.r.URL.EscapedPath(), q)
		if a.typed != nil { // 密碼用完就丟了，要再打一次
			v.Again = c.formOf(a)
		}
	}
	if !r.Link.Empty() {
		v.Send = c.sendView(r, who)
	}
	v.Fill, v.Once = c.settings(a, r)
	if r.Undo != nil {
		v.Undo = c.undoOf(a)
	}
	return v
}

func (c *call) sendView(r *desk.Report, who string) *sendView {
	v := &sendView{Who: who, Link: r.Link.Reveal(), Until: c.clock(r.Expires)}
	if r.Message.Empty() {
		v.Title, v.Label, v.Copy, v.Text = c.t("傳送連結給%s", "Send this link to %s", who), c.t("密碼連結", "Password link"), c.t("複製連結", "Copy link"), v.Link
	} else {
		v.Title, v.Label, v.Copy, v.Text = c.t("傳送訊息給%s", "Send this message to %s", who), c.t("訊息", "Message"), c.t("複製訊息", "Copy message"), r.Message.Reveal()
	}
	return v
}

func (c *call) stepsOf(r *desk.Report) (out []stepView) {
	for _, s := range r.Steps {
		x := stepView{Text: s.Text, Note: s.Note}
		switch s.State {
		case desk.Done:
			x.State = c.t("已完成", "Done")
		case desk.Skipped:
			x.State, x.Weak = c.t("已略過", "Skipped"), true
		case desk.Failed:
			x.State, x.Bad = c.t("失敗", "Failed"), true
		default:
			x.State, x.Weak = c.t("未執行", "Not run"), true
		}
		out = append(out, x)
	}
	return out
}

// fullName 是姓名和帳號，同名的人才分得出來。
func fullName(p *directory.Person) string {
	if p.Name() == p.UID {
		return p.UID
	}
	return p.Name() + " (" + p.UID + ")"
}
