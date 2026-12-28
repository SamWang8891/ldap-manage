package admin

import (
	"cmp"
	"crypto/rand"
	"fmt"
	"net/http"
	"slices"
	"sync"
	"time"

	"ldapdesk/internal/desk"
	"ldapdesk/internal/directory"
	"ldapdesk/internal/scope"
	"ldapdesk/internal/secret"
	"ldapdesk/internal/words"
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
	id     string
	path   string   // 在哪個網址問的
	target string   // 對誰做，log 裡寫的
	on     string   // 選單裡的哪一個，空的是使用者
	home   menuItem // 做完回到哪裡。空的是回 target 的頁面
	danger bool     // 按鈕用警示色
	build  func() (*desk.Plan, error)
	form   *newForm        // 新增使用者填了什麼，回去改的時候要放回去。其他動作是 nil
	edit   *desk.EntryEdit // 在全部欄位那一頁改了什麼，也要放回去
	scope  *scope.Scope    // 服務帳號的範圍勾了什麼
	given  secret.String   // 剛給服務帳號的密碼，結果那一頁顯示一次就丟掉
	bulk   *desk.Bulk      // 表格裡勾了哪些、要改成什麼
	file   *peopleFile     // 一次新增很多人的檔案
	draft  *desk.Draft     // 在樹上新增一筆，填了什麼
	look   bool            // 沒有壞處的也要先看一頁，例如貼了一串名字，要看對到的是誰

	mu      sync.Mutex // 做的時候一直鎖著，同時按兩次的話，第二個等第一個做完，看同一份結果
	shown   *desk.Plan // 給他看過的，還沒看過是 nil
	changed bool       // 按下去的時候已經和看過的不一樣了，要再看一次
	report  *desk.Report
	when    time.Time // 什麼時候做的
}

// keep 是一個人最多記幾個。
const keep = 20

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
	p, err := a.build()
	if err != nil {
		return err
	}
	a.id, a.path = rand.Text(), c.r.URL.Path
	c.v.add(a)
	if c.r.Method == http.MethodPost && p.Light && len(p.Warn) == 0 && !a.look {
		a.shown = p
		if err := c.do(a); err != nil {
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
func (c *call) tell(why string) error {
	r := &desk.Report{Title: why, Nothing: true}
	if c.r.Method == http.MethodPost { // 只是打開來看的，本來就不會改到什麼
		r.Notes = []string{"什麼都沒有改。"}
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
		return c.propose(&ask{target: a.target, on: a.on, home: a.home, build: r.Undo})
	}
	if q.Has("again") {
		a := c.v.find(c.r.URL.Path, q.Get("again"))
		if a == nil {
			return errGone
		}
		c.back = a.backTo(c.back)
		return c.propose(&ask{target: a.target, on: a.on, home: a.home, danger: a.danger, build: a.build, form: a.form, edit: a.edit, scope: a.scope, given: a.given, bulk: a.bulk, file: a.file, draft: a.draft, look: a.look})
	}
	a := c.v.find(c.r.URL.Path, q.Get("id"))
	if a == nil {
		return errGone
	}
	c.back = a.backTo(c.back)
	if c.r.Method == http.MethodPost {
		if v := c.mistyped(a); v != nil {
			c.s.write(c.w, http.StatusUnprocessableEntity, "confirm", v)
			return nil
		}
		if err := c.do(a); err != nil {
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
	p, err := a.build()
	if err != nil {
		return err
	}
	v := c.confirmView(a, p)
	a.shown, a.changed = p, false
	return c.show("confirm", v)
}

// backTo 是不做的話回到哪裡。新增使用者要回到填好的表單。
func (a *ask) backTo(usual menuItem) menuItem {
	switch {
	case a.edit != nil || a.scope != nil:
		return menuItem{Name: "回去改", URL: withParam(a.home.URL, "back", a.id)}
	case a.bulk != nil && a.bulk.Field != "":
		return menuItem{Name: "回去改", URL: withParam(a.path+"?"+queryOf(a.home.URL), "pick", a.id)}
	case a.draft != nil:
		return menuItem{Name: "回去改", URL: withParam(draftURL(*a.draft), "back", a.id)}
	case a.form != nil:
		return menuItem{Name: "回去改", URL: "/people/new?back=" + a.id}
	case a.file != nil:
		return menuItem{Name: "回去改", URL: "/import?back=" + a.id}
	}
	return usual
}

// do 是按下去了。
func (c *call) do(a *ask) error {
	c.v.press(a)
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.report != nil {
		return nil
	}
	p, err := a.build()
	if err != nil {
		return err
	}
	if a.shown == nil {
		return nil
	}
	// 看過之後情況變了，要做的已經不是同一件事：看到「把停用做完」，但是別人先把他恢復了。先給他看
	if a.changed = p.Button != a.shown.Button; a.changed {
		return nil
	}
	r := a.shown.Run()
	switch { // 這兩種都是什麼都還沒做
	case desk.Is(r.Err, desk.Over):
		return r.Err
	case desk.Is(r.Err, desk.Changed):
		a.changed = true
		return nil
	}
	c.finish(a, p.Button, r)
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
	Type    *field // 要先打一次帳號之類的才能按，不用打是 nil
	Button  string
	Danger  bool
	Action  string // 按下去送到哪裡
	Note    string
	Back    menuItem
}

func (c *call) confirmView(a *ask, p *desk.Plan) *confirmView {
	v := &confirmView{
		frame: c.frame(p.Title, cmp.Or(a.on, "/people")), Changed: a.changed, Will: p.Will, Warn: c.s.texts(p.Warn),
		Button: p.Button, Danger: a.danger, Action: c.r.URL.RequestURI(), Back: c.back,
	}
	if p.Type != "" {
		v.Type = &field{Name: "typed", Label: "確定的話，打一次 " + p.Type, Mono: true, Need: true}
	}
	if a.form != nil && c.d.Rights().Admin { // 別人不知道這些是什麼，看了只會以為還要做什麼
		v.Note = "uidNumber、sambaSID 和主要群組會自動處理，不用填。"
	}
	if a.file != nil {
		v.Note = a.file.skipped("這次不會建。做完的那一頁可以接著改。") + a.file.unusedText(c.d.Rights().Admin, c.s.o.Config.Labels.Admin)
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
	Fields  string // 剛建好的人的全部欄位，只給系統管理員
}

type stepView struct {
	Text, State, Note string
	Bad, Weak         bool
}

// sendView 是要傳給他的話，裡面有設密碼連結。只有這裡會寫出來。
type sendView struct {
	Who         string // 高子晴 (zq.kao)
	Title       string // 「把這段話傳給高子晴 (zq.kao)」
	Label, Copy string // 那一格的名稱、複製整格的按鈕
	Text, Link  string
	Until       string // 連結什麼時候過期
}

// reportView 的 b 是現在的資料，斷線的話是 nil。
func (c *call) reportView(a *ask, b *desk.Board) *reportView {
	r, leader := a.report, c.s.o.Config.Labels.Admin
	if c.d.Rights().Admin {
		leader = "你" // 他自己就是
	}
	v := &reportView{
		frame: c.frame(r.Title, cmp.Or(a.on, "/people")), Nothing: r.Nothing && desk.Is(r.Err, desk.NotNow), Steps: stepsOf(r), Notes: c.s.texts(r.Notes[len(r.Fill):]),
		Left: r.Left, Leader: words.Say("還剩下這些要", leader, "處理"), Back: a.home, Create: a.form != nil,
		Copy: c.copyView("notes-text", r.Copy),
	}
	name, who := "他", "他"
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
		v.Back = toList
	default:
		v.Back = menuItem{Name: words.Say("回到", name, "的頁面"), URL: c.along(personURL(a.target))}
		if a.form != nil && c.d.Rights().Admin {
			v.Fields = personURL(a.target) + "/fields"
		}
	}
	if r.OK() && len(r.Steps) > 1 && a.home.URL == "" { // 一次加很多人的，要看得到每一個
		v.Fine = fmt.Sprintf("%d 個步驟都做好了", len(r.Steps))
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
		v.Err, v.Again = c.s.text(r.Err.Error()), withQuery(c.r.URL.EscapedPath(), q)
	}
	if !r.Link.Empty() {
		v.Send = c.sendView(r, who)
	}
	v.Fill, v.Once = a.settings(r)
	if r.Undo != nil {
		v.Undo = c.undoOf(a)
	}
	return v
}

func (c *call) sendView(r *desk.Report, who string) *sendView {
	v := &sendView{Who: who, Link: r.Link.Reveal(), Until: c.clock(r.Expires)}
	if r.Message.Empty() {
		v.Title, v.Label, v.Copy, v.Text = words.Say("把這個連結傳給", who), "設密碼連結", "複製連結", v.Link
	} else {
		v.Title, v.Label, v.Copy, v.Text = words.Say("把這段話傳給", who), "要傳給他的話", "複製整段訊息", r.Message.Reveal()
	}
	return v
}

func stepsOf(r *desk.Report) (out []stepView) {
	for _, s := range r.Steps {
		x := stepView{Text: s.Text, Note: s.Note}
		switch s.State {
		case desk.Done:
			x.State = "做好了"
		case desk.Skipped:
			x.State, x.Weak = "跳過", true
		case desk.Failed:
			x.State, x.Bad = "沒成功", true
		default:
			x.State, x.Weak = "還沒做", true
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
