package tui

import (
	"io"
	"strings"
	"time"

	tea "charm.land/bubbletea/v2"
	"github.com/charmbracelet/x/ansi"
	"golang.org/x/term"

	"ldapdesk/internal/desk"
	"ldapdesk/internal/lang"
	"ldapdesk/internal/secret"
	"ldapdesk/internal/words"
)

// paper 是要離開全螢幕、印在一般畫面上的東西：設密碼連結、給別人的步驟和長指令。全螢幕裡會折行，選起來複製會斷掉。
type paper struct {
	lang   lang.Lang
	title  string
	before string
	text   secret.String // 整段照原樣印，也放進剪貼簿
	at     string        // 幾點印的
	w, h   int           // 終端機有多大。0 是不知道
	quit   <-chan struct{}
	then   func() // 印出來之後
	back   bool   // 他按了鍵回來
	leave  bool   // 他按了 Ctrl+C

	in  io.Reader
	out io.Writer
}

func (p *paper) SetStdin(r io.Reader)  { p.in = r }
func (p *paper) SetStdout(w io.Writer) { p.out = w }
func (p *paper) SetStderr(io.Writer)   {}

// Run 印出來，等他按 Enter。直接寫到終端機，不交給 bubbletea，因為它可以打開除錯用的 log，連結不能進去。
func (p *paper) Run() error {
	// 前面印過的往上推到看不到的地方，往上捲還在。別人的連結就在旁邊的話，用滑鼠會選錯
	if _, err := io.WriteString(p.out, strings.Repeat("\n", p.h)+ansi.CursorHomePosition); err != nil {
		return err
	}
	if err := p.write(p.out); err != nil {
		return err
	}
	if p.then != nil {
		p.then()
	}
	if _, err := io.WriteString(p.out, p.lang.T("按 Enter 返回", "Press Enter to go back")+" "); err != nil {
		return err
	}
	if f, ok := p.in.(interface{ Fd() uintptr }); ok && term.IsTerminal(int(f.Fd())) { // 不然按的鍵會印出來，Esc 也要再按 Enter 才收得到
		if before, err := term.MakeRaw(int(f.Fd())); err == nil {
			defer term.Restore(int(f.Fd()), before)
		}
	}
	pressed := make(chan byte, 1)
	go func() {
		b := make([]byte, 16)
		for {
			n, err := p.in.Read(b)
			if err != nil {
				pressed <- 0
				return
			}
			if n > 1 && b[0] == '\x1b' { // 方向鍵那些也是 Esc 開頭
				continue
			}
			if i := strings.IndexAny(string(b[:n]), "\r\nq\x1b\x03"); i >= 0 {
				pressed <- b[i]
				return
			}
		}
	}()
	select {
	case k := <-pressed:
		p.back, p.leave = k != 0, k == '\x03'
	case <-time.After(idle): // 等的時候 tick 停住了，不自己數的話永遠不會離開
	case <-p.quit: // 被叫停的時候不能還在等
	}
	return nil
}

func (p *paper) write(w io.Writer) error {
	text, before := p.text.Reveal(), ""
	if p.before != "" {
		before = Clean(p.before) + "\n"
	}
	rule := "──── " + Clean(p.title) + "  " + p.at + " "
	_, err := io.WriteString(w, "\n"+rule+strings.Repeat("─", max(4, p.w-Width(rule)))+"\n"+before+"\n"+text+"\n\n"+
		ansi.SetSystemClipboard(text)+
		p.lang.T("已複製到剪貼簿。若終端機不支援，請以滑鼠選取複製", "Copied to the clipboard. If your terminal doesn't support that, select the text with the mouse")+"\n")
	return err
}

// sheet 補上是誰的、幾點印的，好幾張印在一起才分得出來。
func (m *model) sheet(p paper) *paper {
	p.lang = m.cfg.Lang
	p.at = words.Clock(m.cfg, m.o.Now(), m.o.Now())
	p.w, p.h, p.quit = m.w, m.h, m.ctx.Done()
	return &p
}

func (m *model) print(p *paper) tea.Cmd {
	return m.exec(p, func(err error) tea.Msg {
		return answer{0, func() tea.Cmd {
			if p.back {
				m.touched = m.o.Now()
			}
			switch {
			case p.leave:
				return tea.Quit
			case err != nil:
				return m.fail(err)
			}
			return nil
		}}
	})
}

// linkPaper 印整段可以傳給他的訊息。
func (m *model) linkPaper(r *desk.Report) *paper {
	return m.sheet(paper{title: r.Title, before: m.t("將以下內容傳給對方。連結僅限本人使用，請勿公開", "Send the text below to the user. The link is for them only, so don't share it anywhere else"), text: r.Message})
}

// printCopy 印出可以整段傳給別人的文字，title 要說是給誰的。設定檔的步驟可以用反引號標指令，那是給網頁看的。
func (m *model) printCopy(title string, c desk.Copy) tea.Cmd {
	return m.print(m.sheet(paper{title: title, text: secret.New(cleanLines(words.Plain(c.Text)))}))
}

// cleanLines 和 Clean 一樣，但是留著換行。
func cleanLines(s string) string {
	lines := strings.Split(s, "\n")
	for i := range lines {
		lines[i] = Clean(lines[i])
	}
	return strings.Join(lines, "\n")
}

// longest 是離開全螢幕之後，最多再等多久。LDAP 沒有回應的話每一步 10 秒就會放棄，所以平常用不到這麼久。
const longest = time.Minute

// finish 在離開全螢幕之後，把還沒說完的結果印出來。不然做到一半離開的人會不知道到底有沒有做。
func (m *model) finish(out io.Writer) error {
	j := m.job
	if j == nil || j.told {
		return nil
	}
	if !j.finished() {
		if _, err := io.WriteString(out, m.t("正在執行「%s」，等待完成…", `Waiting for "%s" to finish…`, Clean(j.plan.Title))+"\n"); err != nil {
			return err
		}
	}
	select {
	case <-j.ready:
	case <-time.After(longest):
		_, err := io.WriteString(out, m.t("等待逾時，無法確認是否完成。請再執行一次，已完成的步驟會略過",
			"Timed out, so it may or may not have finished. Run it again. Steps already done are skipped")+"\n")
		return err
	}
	r := j.report
	title := Clean(r.Title) + "\n"
	if hasLink(r) {
		if err := m.linkPaper(r).write(out); err != nil {
			return err
		}
		title = "" // 印連結的時候寫過了
		forget(r)
	}
	_, err := io.WriteString(out, title+Text(m.reportLines(r, 80)))
	return err
}

func hasLink(r *desk.Report) bool { return !r.Link.Empty() || !r.Message.Empty() }

// forget 丟掉連結。只給按的人看一次，不留在畫面後面。
func forget(r *desk.Report) { r.Link, r.Message = secret.String{}, secret.String{} }
