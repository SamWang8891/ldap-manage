package tui

import (
	"context"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	tea "charm.land/bubbletea/v2"
	"github.com/charmbracelet/colorprofile"

	"ldapdesk/internal/config"
	"ldapdesk/internal/desk"
	"ldapdesk/internal/diagnose"
	"ldapdesk/internal/directory"
	"ldapdesk/internal/lang"
)

const (
	loginsEvery = 5 * time.Second
	ldapEvery   = 30 * time.Second
	idle        = 8 * time.Hour // 這麼久沒有按鍵就離開。直接關掉 ssh 視窗的話，容器和登入好的連線會一直留著

	pause = 500 * time.Millisecond // 等到之後停這麼久才算是重新按的

	leastW, leastH = 50, 14 // 比這個小就排不下了
)

// screen 是一個畫面。小畫面疊在主畫面上，關掉就回到下面那一個。
type screen interface {
	// press 最先拿到按鍵，處理了就回傳 true。正在打字的畫面要全部收下，字才不會變成快速鍵。
	press(m *model, k tea.KeyPressMsg) (tea.Cmd, bool)
	// keys 是現在可以按的。最下面那一行、? 的清單、按下去會做什麼都看這一份，不會寫的和做的不一樣。
	keys(m *model) []key
	// draw 畫中間那一塊，剛好 h 行，每行剛好 w 格。
	draw(m *model, w, h int) []string
}

// working 是正在填、正在確認或正在做的畫面。這時候背景不更新，免得做到一半底下的東西變了。
type working interface{ working() }

// typist 是可以打字的畫面，貼上的字會送到這裡。
type typist interface {
	paste(m *model, s string) tea.Cmd
	writing() bool // 現在打的每個字都是字，不是快速鍵
}

// refresher 的內容要跟著登入紀錄一起更新。
type refresher interface{ refresh(m *model) tea.Cmd }

// key 是一個按鍵。
type key struct {
	on   string // 按什麼，有好幾個就用空白分開
	show string // 畫面上怎麼寫這個鍵，空的就是 on
	text string // 會做什麼，放在最下面那一行。空的代表按了有用，但是不列出來
	long string // ? 裡寫的，空的就是 text
	who  bool   // 是對選到的人做的
	do   func() tea.Cmd
}

func (k key) name() string {
	if k.show != "" {
		return k.show
	}
	return k.on
}

type model struct {
	ctx  context.Context
	o    Options
	cfg  *config.Config
	desk *desk.Desk
	own  bool // desk 是中間重新登入的，要自己關

	w, h   int
	theme  Theme
	ground ground
	plain  bool                 // 有設 NO_COLOR
	colors colorprofile.Profile // 終端機有幾種顏色
	look   look
	asked  time.Time // 上次問終端機底色的時間

	stack  []screen
	note   string      // 按了鍵之後要說的一句話，按下一個鍵就不見
	bad    bool        // note 是不是壞消息
	said   string      // 按這個鍵之前的 note
	cursor *tea.Cursor // 正在打字的地方，每次畫的時候重算

	waiting bool // 正在等 ask 的答案
	since   time.Time
	turn    int       // 第幾次 ask，不等了的答案回來時要認得出來
	early   bool      // 等的時候他已經在按了
	deaf    time.Time // 到這個時候以前的按鍵都不算，見 press

	board      *desk.Board
	people     []desk.Item // 需要處理的在前面
	findings   []diagnose.Finding
	serverNote string
	serverErr  error
	ldapErr    error // 上次更新 LDAP 失敗的原因。畫面還是舊的資料
	logErr     error
	loads      int
	loading    bool
	reading    bool
	loadedAt   time.Time // 上次開始更新 LDAP 的時間
	readAt     time.Time // 上次開始更新登入紀錄的時間
	dated      bool      // 剛做完一件事，名單還是做之前的

	job    *job // 正在做的動作
	warned bool // 做到一半按過一次 Ctrl+C 了

	over      error     // 登入的人權限或密碼變了，要重新登入才能再看
	again     error     // 打開的時候連不到 LDAP，他要離開再連一次
	touched   time.Time // 上次按鍵或貼上的時間
	forgotten bool      // 太久沒有按，自己離開的

	// 測試會換掉的
	after func(time.Duration, tea.Msg) tea.Cmd
	exec  func(tea.ExecCommand, tea.ExecCallback) tea.Cmd
}

func newModel(ctx context.Context, o Options, noColor bool) *model {
	if o.Now == nil {
		o.Now = time.Now
	}
	m := &model{
		ctx: ctx, o: o, cfg: o.Config, desk: o.Desk, theme: o.Theme, plain: noColor,
		after: func(d time.Duration, msg tea.Msg) tea.Cmd {
			return tea.Tick(d, func(time.Time) tea.Msg { return msg })
		},
		exec: tea.Exec,
	}
	m.touched = o.Now()
	m.paint()
	if o.Desk == nil {
		m.push((&logins{alone: true}).only(""))
	} else {
		m.push(newHome())
	}
	return m
}

// t 用現在的語言說，寫法看 lang.T。
func (m *model) t(zh, en string, args ...any) string { return m.cfg.T(zh, en, args...) }

type (
	tickMsg   struct{}
	groundMsg struct{} // 該問終端機底色了
	wakeMsg   struct{} // 又可以按了，只是要再畫一次
)

// answer 是背景的事做完了，then 回到畫面上接著做。turn 是 0 代表沒有人在等。
type answer struct {
	turn int
	then func() tea.Cmd
}

// news 是背景讀回來的新資料。
type news struct {
	turn       int
	base       *desk.Board // 只更新登入紀錄的話，是照哪一份改的
	board      *desk.Board
	lang       lang.Lang // board 是用哪一種語言寫的
	people     []desk.Item
	findings   []diagnose.Finding
	serverNote string
	serverErr  error
	err        error
}

func (m *model) Init() tea.Cmd {
	return tea.Batch(m.tick(), m.askGround())
}

func (m *model) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	switch msg := msg.(type) {
	case tea.WindowSizeMsg:
		m.w, m.h = msg.Width, msg.Height
	case tea.KeyPressMsg:
		m.touched = m.o.Now()
		return m, m.press(msg)
	case tea.PasteMsg:
		m.touched = m.o.Now()
		if t, ok := m.top().(typist); ok && !m.waiting && !m.small() {
			return m, t.paste(m, msg.Content)
		}
	case tea.BackgroundColorMsg:
		if m.theme == Auto { // 亮色、暗色的時候回答的是我們自己換的底色
			m.ground = bright
			if msg.IsDark() {
				m.ground = dim
			}
			m.paint()
		}
	case tea.ColorProfileMsg:
		m.colors = msg.Profile
		m.paint()
	case groundMsg:
		return m, m.askGround()
	case tickMsg:
		return m, m.tick()
	case news:
		return m, m.receive(msg)
	case jobDone:
		return m, m.finished(msg)
	case answer:
		if msg.turn != 0 {
			if !m.waiting || msg.turn != m.turn {
				return m, nil
			}
			m.waiting = false
			if m.early {
				m.early, m.deaf = false, m.o.Now().Add(pause)
				return m, tea.Batch(msg.then(), m.after(pause, wakeMsg{}))
			}
		}
		return m, msg.then()
	}
	return m, nil
}

func (m *model) press(k tea.KeyPressMsg) tea.Cmd {
	switch name := k.String(); {
	case name == "ctrl+c":
		return m.interrupt()
	case m.small(): // 看不到畫面的時候不能按，不然會按到看不到的東西
		return nil
	case m.waiting:
		m.early = name != "esc"
		m.waiting = m.early
		return nil
	case m.o.Now().Before(m.deaf): // 等的時候就在連按，畫面打開之後剩下的幾下會按到不該按的那一列
		return nil
	}
	m.said, m.note = m.note, ""
	if t, ok := m.top().(typist); !ok || !t.writing() {
		var chinese bool
		if k, chinese = halfWidth(k); chinese {
			m.say(m.t("請將輸入法切換為英文", "Switch your input method to English"))
			return nil
		}
	}
	if cmd, done := m.top().press(m, k); done {
		return cmd
	}
	for _, x := range m.top().keys(m) {
		if x.do == nil || !slices.Contains(strings.Fields(x.on), k.String()) {
			continue
		}
		if x.who && m.dated { // 剛停用的人，d 現在還是停用，等一下就變成恢復了
			m.say(m.notYet())
			return nil
		}
		return x.do()
	}
	return nil
}

// notYet 是還在讀的時候按了鍵要說的。
func (m *model) notYet() string {
	return m.t("讀取中，按鍵暫時無效", "Loading, keys are ignored for now")
}

// halfWidth 把全形的英數字當成一般的。chinese 是輸入法還在中文，打進來的不是按鍵。lang:same
func halfWidth(k tea.KeyPressMsg) (out tea.KeyPressMsg, chinese bool) {
	r, _ := utf8.DecodeRuneInString(k.Text)
	switch {
	case r >= '！' && r <= '～':
		r -= '！' - '!'
		return tea.KeyPressMsg{Code: r, Text: string(r)}, false
	case r == '\u3000':
		return tea.KeyPressMsg{Code: tea.KeySpace, Text: " "}, false
	}
	return k, r >= utf8.RuneSelf && r != utf8.RuneError
}

// interrupt 是 Ctrl+C。正在做事的時候第一次不離開，不然他會以為什麼都沒發生。
func (m *model) interrupt() tea.Cmd {
	if m.job != nil && !m.job.finished() && !m.warned {
		m.warned = true
		return nil
	}
	return tea.Quit
}

func (m *model) top() screen { return m.stack[len(m.stack)-1] }

func (m *model) push(s screen) { m.stack = append(m.stack, s) }

// close 關掉 s 和疊在它上面的。已經關掉了就不動。
func (m *model) close(s screen) {
	if i := slices.Index(m.stack, s); i > 0 {
		m.stack = m.stack[:i]
	}
}

// back 是 q：回上一層。在最下面那一層要按兩次才離開，一路按 q 退回來的人才不會不小心離開。
func (m *model) back() tea.Cmd {
	sure := m.t("再按一次 q 離開", "Press q again to quit")
	switch {
	case len(m.stack) > 1:
		m.close(m.top())
	case m.said == sure:
		return tea.Quit
	default:
		m.say(sure)
	}
	return nil
}

func (m *model) busy() bool {
	return slices.ContainsFunc(m.stack, func(s screen) bool { _, ok := s.(working); return ok })
}

func (m *model) small() bool { return m.w < leastW || m.h < leastH }

func (m *model) say(text string) { m.note, m.bad = text, false }

// fail 把錯誤寫在最下面。要重新登入才能繼續的話，問他要不要。
func (m *model) fail(err error) tea.Cmd {
	return m.failIn(nil, err)
}

// failIn 和 fail 一樣，但是寫在 f 裡錯的那一格。
func (m *model) failIn(f *form, err error) tea.Cmd {
	switch {
	case desk.Is(err, desk.Over):
		return m.expire(err)
	case directory.Is(err, directory.Unreachable) && !m.desk.Alive():
		return m.lost()
	case f != nil:
		f.fail(err)
	default:
		m.note, m.bad = m.cfg.Err(err), true
	}
	return nil
}

// ask 在背景問 LDAP，問到了再接著做。連線已經斷了就不用問，等再久也沒有用，直接問他要不要重新登入。
func (m *model) ask(work func(d *desk.Desk) (then func() tea.Cmd)) tea.Cmd {
	d := m.desk
	if !d.Alive() {
		return m.lost()
	}
	return m.wait(func() func() tea.Cmd { return work(d) })
}

// wait 等 work 做完。等的時候只能按 Esc，所以同一件事不會問兩次。
// work 在別的 goroutine 跑，不能碰 model，要改畫面的事放在它回傳的函式裡。
func (m *model) wait(work func() (then func() tea.Cmd)) tea.Cmd {
	m.turn++
	m.waiting, m.since, m.early = true, m.o.Now(), false
	turn := m.turn
	return func() tea.Msg { return answer{turn, work()} }
}

// fetch 和 ask 一樣，但是不用等，畫面照常可以按。
func fetch(work func() (then func() tea.Cmd)) tea.Cmd {
	return func() tea.Msg { return answer{0, work()} }
}

// common 是每個可以看的畫面都有的按鍵，leave 是 q 會做什麼。
func (m *model) common(leave string) []key {
	out := []key{{on: "t", text: m.t("主題", "Theme"), long: m.t("切換主題：自動、亮色、暗色", "Switch theme: auto, light, or dark"), do: m.nextTheme}}
	if !m.drafting() {
		out = append(out, key{on: "T", text: m.t("語言", "Language"), long: m.t("切換語言 (English)", "Switch language (Chinese)"), do: m.nextLang})
	}
	return append(out,
		key{on: "q", text: leave, do: m.back},
		key{on: "?", text: m.t("說明", "Help"), do: m.help},
	)
}

// place 是 list 裡按 on 的那一個在第幾個。
func place(list []key, on string) int {
	return slices.IndexFunc(list, func(k key) bool { return k.on == on })
}

// 到處都有的鍵上面的字。
func (m *model) quitText() string   { return m.t("離開", "Quit") }
func (m *model) backText() string   { return m.t("返回", "Back") }
func (m *model) selectText() string { return m.t("選擇", "Select") }
