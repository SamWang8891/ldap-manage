package tui

import (
	"charm.land/bubbles/v2/textinput"
	tea "charm.land/bubbletea/v2"
)

// input 是一格可以打字的。只用 textinput 編輯，畫的部分在 typed。
type input struct {
	textinput.Model
	marked bool // 原本的字整個選起來了：打字就蓋掉，按左右鍵就留著
}

func newInput(value string) input {
	t := textinput.New()
	t.SetVirtualCursor(false)        // 不然它會一直用計時器讓自己的游標閃，可是我們沒有畫那個
	t.KeyMap.Paste.SetEnabled(false) // Ctrl+V 會去跑系統的剪貼簿指令，在 ssh 裡拿到的是別台的。終端機自己的貼上不受影響
	t.SetValue(value)
	t.CursorEnd()
	t.Focus()
	return input{Model: t}
}

// mark 把現在的字整個選起來。
func (i *input) mark() {
	i.CursorEnd()
	i.marked = i.Value() != ""
}

func (i *input) edit(msg tea.Msg) tea.Cmd {
	if i.marked {
		i.marked = false
		switch msg := msg.(type) {
		case tea.PasteMsg:
			i.SetValue("")
		case tea.KeyPressMsg:
			if msg.Text != "" || msg.Code == tea.KeyBackspace || msg.Code == tea.KeyDelete {
				i.SetValue("")
			}
		}
	}
	var cmd tea.Cmd
	i.Model, cmd = i.Update(msg)
	return cmd
}

// typed 是那一格現在看得到的部分，剛好 w 格。x、y 是它在中間那一塊的位置，用來放游標：
// 要用終端機真的游標，中文輸入法選字的視窗才會跟在旁邊。字太長就往左捲，游標一定看得到。
func (m *model) typed(t input, x, y, w int) []Line {
	r := []rune(t.Value())
	before, after := []rune(Clean(string(r[:t.Position()]))), Clean(string(r[t.Position():]))
	from := len(before) // 從游標往回找放得下的。從頭開始找的話，貼上很長的字會卡住
	for from > 0 && Width(string(before[from-1:])) < w {
		from--
	}
	left := string(before[from:])
	m.cursor = tea.NewCursor(1+x+Width(left), 2+y) // 左邊空一格，上面有標題列和一條線
	if t.marked && Width(left) < w {
		return []Line{{Picked, left}, {Plain, Fit("", w-Width(left))}}
	}
	return []Line{{Plain, Fit(left+after, w)}}
}
