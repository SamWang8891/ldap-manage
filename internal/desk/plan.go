package desk

import (
	"cmp"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"time"

	"ldapdesk/internal/directory"
	"ldapdesk/internal/lang"
	"ldapdesk/internal/secret"
	"ldapdesk/internal/sshkey"
	"ldapdesk/internal/store"
)

// Plan 是還沒動手的動作，先給人看會發生什麼事。
type Plan struct {
	Title  string   // 例如「停用許志豪 (zh.xu)」
	Will   []string // 會做什麼
	Warn   []string // 按之前要知道的事
	Button string   // 按鈕上的字，寫會發生什麼事
	Type   string   // 要先打一次這個字才能做，例如刪人要打他的帳號。空的是不用。打了什麼交給 Typed
	Option string   // 可以另外勾選的一件事，例如「刪除 2 把 SSH 金鑰」，預設不勾。空的是沒有。勾了交給 Choose
	Light  bool     // 做了沒有壞處，也馬上改得回來。沒有 Warn 的話，網頁按一下就做，不用先看一頁

	d       *Desk
	typed   bool   // Type 打對了
	chosen  *bool  // Option 勾了沒有。again 會看，所以放在外面
	action  string // 操作紀錄裡的動作名稱
	target  string
	near    []string // 除了 target 和每一步的人，還有誰這時候也不能動
	steps   []step
	done    string   // 全部做完的標題
	notDone string   // 只做了一半的標題，這時候一定已經改了一些，不能說沒有改。只有一步的動作不用寫
	nothing string   // 什麼都沒做的標題。空的是「未變更」
	goOn    string   // 只做了一半的話，接下來按哪裡
	unsure  string   // 第一步就斷線，不知道有沒有做到的話，接下來怎麼辦。空的是 Desk.runAgain
	basis   []string // 決定要這樣做的依據。按下去的時候變了，要再給他看一次
	was     string   // 現在是什麼，按下去的時候要一模一樣，變少也不行。看得到要改成什麼、但是不一定看得出是從什麼改的才用
	aside   []string // Will 裡面多了也不用再看一次的
	notes   []string // 做完要提醒的
	fill    []Setting
	undo    func() (*Plan, error)
	copy    Copy
	after   func(*Report)
	again   func() (*Plan, error)
}

// Report 是做完的結果。
type Report struct {
	Title   string
	Steps   []Step
	Err     error                 // 第一個出錯的原因，都好了是 nil
	Link    secret.String         // 密碼連結。只給按按鈕的人看
	Expires time.Time             // 連結什麼時候過期
	Notes   []string              // 做完要提醒的
	Left    []string              // 還剩下要系統管理員處理的
	Nothing bool                  // 什麼都沒有改，原因在 Err
	Message secret.String         // 可以整段傳給他的話，連結也在裡面。只給按按鈕的人看
	Copy    Copy                  // 可以複製給別人的文字，裡面沒有密碼和連結
	Fill    []Setting             // 要填進那個服務的設定。Notes 的最前面也是這幾項，給一行一行印的指令用
	Undo    func() (*Plan, error) // 改回剛剛的樣子，不能的話是 nil
	Made    []Made                // 一次新增很多人的時候，建出來的每一個
}

// Copy 是可以整段複製給別人的文字。沒有的話 Text 是空的。
type Copy struct {
	Button string // 例如「複製給系統管理員」
	Text   string
}

func (r *Report) OK() bool { return r.Err == nil }

type State int

const (
	Todo    State = iota // 前面出錯，還沒做到
	Done                 // 做好了
	Skipped              // 本來就是這樣，或不用做，看 Note
	Failed
)

type Step struct {
	Text  string
	State State
	Note  string
	who   string // 同 step 的
	look  bool   // 同 step 的
	also  []also // 同 step 的
}

// Who 是一次動很多人的時候，這一步是對誰做的：帳號，不是人的是 DN。別的動作是空的。
func (s Step) Who() string { return s.who }

// step 的 run 回傳 Done 或 Skipped，和要不要補一句話。
type step struct {
	text string
	who  string // 一次動很多人的時候，這一步是對誰做的。別的動作不用寫，看 Plan.target
	look bool   // 只是先試試看，沒有動到要改的東西，做了不算改了一半
	soft bool   // 失敗了也繼續做後面同樣是 soft 的，例如一個一個加群組
	also []also // 做好了的話，在這些人底下也各記一筆操作紀錄
	run  func() (State, string, error)
}

// also 是改一筆資料的時候，一起動到的一個人：群組加減了他，或他的主要群組換了編號。
// 操作紀錄寫的是那一筆資料，不另外記的話，在他那裡查不到是誰改的。
type also struct{ who, text string }

// plan 建立一個動作。build 每次都重新讀 LDAP、重新檢查，回傳完整的 Plan。
// 先叫一次給人看，按下去的時候再叫一次才動手，所以中間有人改過東西、或按了兩次都沒關係：
// 要做的事他沒看過 (covers)，就先不做。
func (d *Desk) plan(build func() (*Plan, error)) (*Plan, error) {
	p, err := build()
	if err != nil {
		return nil, err
	}
	p.d, p.again = d, build
	return p, nil
}

// planOr 是有一件事可以另外勾選的動作。build 的 on 是勾了沒有，沒勾的時候要把那件事寫在 Option。
func (d *Desk) planOr(build func(on bool) (*Plan, error)) (*Plan, error) {
	on := new(bool)
	p, err := d.plan(func() (*Plan, error) { return build(*on) })
	if err == nil {
		p.chosen = on
	}
	return p, err
}

// Choose 收他有沒有勾 Option。沒有 Option 的動作不會怎樣。
func (p *Plan) Choose(on bool) {
	if p.chosen != nil && p.Option != "" {
		*p.chosen = on
	}
}

// Chosen 說 Option 勾了沒有。
func (p *Plan) Chosen() bool { return p.chosen != nil && *p.chosen }

// heed 加要緊的提醒：看的時候還沒有、按下去的時候才有的話，要再給他看一次。
// 一般的提醒直接放 Warn。那些會自己變 (時間、登入紀錄)，不能因為這樣就擋著不讓他做。
func (p *Plan) heed(s ...string) {
	p.Warn, p.basis = append(p.Warn, s...), append(p.basis, s...)
}

// fingerprints 是哪幾把 SSH 金鑰，放進 basis 用。畫面上只寫有幾把，多了或換了一把都要再給他看一次，不管是要刪還是要留。
func fingerprints(keys []string) []string {
	out := make([]string, len(keys))
	for i, k := range keys {
		out[i] = cmp.Or(sshkey.Read(k).Fingerprint, k)
	}
	return out
}

// Seen 是給他看的這一份的代號。同一個確認頁在兩個分頁打開，中間有人改過的話，兩頁的代號不一樣。
func (p *Plan) Seen() string {
	sum := sha256.Sum256(fmt.Appendf(nil, "%q", [][]string{{p.Title, p.Button, p.Option, p.was}, p.Will, p.Warn, p.basis}))
	return hex.EncodeToString(sum[:8])
}

// covers 說 now 要做的，看著 p 的人是不是都看過了。
// 變少沒關係：有人先做掉一部分，或是上次停在一半，剩下的照做就好。多了或換了，就不是他答應的那件事。
func (p *Plan) covers(now *Plan) bool {
	if p.was != now.was {
		return false
	}
	seen := slices.Concat(p.Will, p.basis, now.aside)
	if p.Chosen() { // 勾的那一件寫在旁邊，不在 Will 裡
		seen = append(seen, p.Option)
	}
	return !slices.ContainsFunc(slices.Concat(now.Will, now.basis), func(s string) bool { return !slices.Contains(seen, s) })
}

// Typed 收他打的字。和 Type 不一樣的話是 BadInput，Run 也不會做。
func (p *Plan) Typed(s string) error {
	if p.typed = strings.EqualFold(strings.TrimSpace(s), p.Type); !p.typed {
		return wrongInput("typed", "請輸入「%s」以確認", `Type "%s" to confirm`, p.Type)
	}
	return nil
}

var errChanged = refuse(Changed, "資料剛有變更，請重新確認", "This just changed. Review it again")

// busy 是正在改的對象。好幾個人在同一個管理網站上，同時對同一個人按下去的話，兩邊重新檢查的時候都還沒有變，
// 就會各做一次，例如恢復兩次，先拿到的那個連結就壞了。所以同一個對象一次只做一個動作，後來的等前面的做完才檢查。
// 只管得到同一個程式。TUI 和指令是另外的程式，一起按還是可能撞到。
var busy = busyList{on: map[string]bool{}, done: sync.NewCond(new(sync.Mutex))}

type busyList struct {
	done *sync.Cond // 有人做完了。它的鎖也管 on
	on   map[string]bool
}

// take 等到這些都沒有人在改，再一次全部佔住，所以兩個都動很多人的動作不會互相等。回傳的要在做完的時候叫。
func (b *busyList) take(names []string) (release func()) {
	b.done.L.Lock()
	defer b.done.L.Unlock()
	for slices.ContainsFunc(names, func(n string) bool { return b.on[n] }) {
		b.done.Wait()
	}
	for _, n := range names {
		b.on[n] = true
	}
	return func() {
		b.done.L.Lock()
		defer b.done.L.Unlock()
		for _, n := range names {
			delete(b.on, n)
		}
		b.done.Broadcast()
	}
}

// targets 是這個動作會改到誰。一次動很多人的，每一步寫的是那一個人。改群組的話，加減的那些人也算：
// 剛好有人正在停用他的話，停用的人看不到他剛剛加進來的群組，就不會移出。
func (p *Plan) targets() []string {
	out := some(strings.ToLower(p.target))
	for _, x := range p.near {
		out = union(out, some(strings.ToLower(x)))
	}
	for _, s := range p.steps {
		out = union(out, some(strings.ToLower(s.who)))
		for _, a := range s.also {
			out = union(out, some(strings.ToLower(a.who)))
		}
	}
	return out
}

// Run 動手做，並寫一筆操作紀錄。
func (p *Plan) Run() *Report {
	d := p.d
	d.run.Lock()
	defer d.run.Unlock()
	defer busy.take(p.targets())()

	fresh, err := p.again()
	if err == nil && !p.covers(fresh) {
		err = errChanged
	}
	if err == nil && fresh.Type != "" && !p.typed {
		err = p.Typed("")
	}
	if err != nil {
		return &Report{Title: p.untouched(), Nothing: true, Err: err}
	}
	return d.work(fresh)
}

// work 一步一步做，再寫操作紀錄。要排隊、看有沒有變過的，Run 都看好了。
func (d *Desk) work(p *Plan) *Report {
	p.d = d
	r := &Report{Title: p.done, Notes: slices.Clone(p.notes), Copy: p.copy, Fill: p.fill, Undo: p.undo}
	stop, cut, wrote := false, false, false
	for _, s := range p.steps {
		var err error
		out := Step{Text: s.text, who: s.who, look: s.look, also: s.also}
		if !stop && (s.soft || r.Err == nil) {
			out.State, out.Note, err = s.run()
			if err != nil {
				if x, ok := errors.AsType[partly](err); ok {
					err, wrote = x.error, true
				}
				out.State, out.Note = Failed, d.cfg.Err(err)
				if r.Err == nil {
					r.Err = err
				}
				cut = directory.Is(err, directory.Unreachable)
				stop = cut || !s.soft
			}
		}
		r.Steps = append(r.Steps, out)
	}
	if r.Err != nil {
		p.failed(r, cut, wrote)
	}
	if p.after != nil {
		p.after(r)
	}
	err := d.audit(p.action, p.target, r)
	if err == nil {
		err = d.auditAlso(p.action, r.Steps)
	}
	if err != nil {
		if d.rights.Admin { // 原因是資料庫說的，要修得了的人才看得懂
			r.Notes = append(r.Notes, d.t("操作紀錄寫入失敗：%s", "Couldn't write to the audit log: %s", err))
		} else {
			r.Notes = append(r.Notes, d.t("操作紀錄寫入失敗，請聯絡%s", "Couldn't write to the audit log. Contact your %s", d.admin()))
		}
	}
	return r
}

func (p *Plan) untouched() string { return cmp.Or(p.nothing, p.d.t("未變更", "No changes")) }

// failed 寫沒有全部做完的標題。說錯的話，他會去找一個不存在的人，或是把已經好的再做一次。
// cut 是斷線了，wrote 是出錯的那一步已經改了一部分。
func (p *Plan) failed(r *Report, cut, wrote bool) {
	r.Notes, r.Copy, r.Fill, r.Undo = nil, Copy{}, nil, nil
	half := wrote && !cut || slices.ContainsFunc(r.Steps, func(s Step) bool { return s.State == Done && !s.look })
	unsure := p.d.t("無法確認「%s」是否完成", `Can't tell whether "%s" finished`, p.Title)
	switch {
	case half:
		r.Title = cmp.Or(p.notDone, unsure)
	case cut:
		r.Title = unsure
	default:
		r.Title, r.Nothing = p.untouched(), true
	}
	next := ""
	switch {
	case half && p.goOn != "":
		next = p.goOn
	case cut:
		next = cmp.Or(p.unsure, p.d.runAgain())
	}
	if cut {
		r.Notes = append(r.Notes, p.d.t("LDAP 連線中斷，無法確認最後一步是否成功", "Lost the LDAP connection. The last step may or may not have finished"))
	}
	if next != "" {
		r.Notes = append(r.Notes, next)
	}
}

// audit 記下誰對誰做了什麼。這台沒有資料庫就不記，LDAP 自己的 accesslog 一樣會記到本人。
func (d *Desk) audit(action, target string, r *Report) error {
	if d.o.Store == nil || action == "" { // 一次新增很多人的，每個人自己已經記過了
		return nil
	}
	if slices.ContainsFunc(r.Steps, func(s Step) bool { return s.who != "" }) {
		return d.auditEach(action, r.Steps)
	}
	var did []string
	for _, s := range r.Steps {
		if s.State == Done {
			did = append(did, s.Text)
		}
	}
	detail := d.cfg.Lang.Join(did)
	if len(r.Left) > 0 { // 做完的那一頁關掉之後，只剩這裡查得到還有什麼沒處理
		detail += d.t("；未完成：%s", "; not done: %s", d.cfg.Lang.Join(r.Left))
	}
	result := "ok"
	if r.Err != nil {
		result = d.cfg.Err(r.Err)
	}
	return d.o.Store.WriteAudit(store.Audit{
		At: d.o.Now().UTC(), Actor: d.uid, Via: d.o.Via, Action: action, Target: target,
		Detail: detail, Result: result,
	})
}

func (d *Desk) auditAlso(action string, steps []Step) error {
	for _, s := range steps {
		if s.State != Done {
			continue
		}
		for _, x := range s.also {
			if err := d.audit(action, x.who, &Report{Steps: []Step{{Text: x.text, State: Done}}}); err != nil {
				return err
			}
		}
	}
	return nil
}

// partly 是這一步出錯之前已經改了一部分，不能說「未變更」。
type partly struct{ error }

func (e partly) Unwrap() error { return e.error }

// write 做一個寫入，再用 check 讀回來確認。
// 逾時的時候 server 可能其實做好了，所以不管有沒有錯誤都讀回來看，看到的才算數。
func write(do func() error, check func() (bool, error)) error {
	err := do()
	if err != nil && !directory.Is(err, directory.Unreachable) {
		return err
	}
	ok, err2 := check()
	switch {
	case err2 == nil && ok:
		return nil
	case err != nil:
		return err
	case err2 != nil:
		return partly{err2}
	}
	return partly{lang.Err("LDAP 回報成功，但讀回的資料不符。請檢查 LDAP server", "LDAP reported success, but the data read back doesn't match. Check the LDAP server")}
}

func who(p *directory.Person) string {
	if p.DisplayName == "" || strings.EqualFold(p.DisplayName, p.UID) {
		return p.UID
	}
	return p.DisplayName + " (" + p.UID + ")"
}
