package tui

import (
	"cmp"
	"fmt"
	"slices"

	tea "charm.land/bubbletea/v2"

	"ldapdesk/internal/config"
	"ldapdesk/internal/desk"
	"ldapdesk/internal/store"
	"ldapdesk/internal/words"
)

const twoSides = 100 // 寬到這樣才同時放得下名單和一個人

// who 是名單上的一個人。兩個組織可以各有一個同名的帳號，所以要連組織一起認。
type who struct{ uid, org string }

// home 是主畫面：左邊名單，右邊選到的人。從登入紀錄、群組這些地方打開一個人的時候也用它，那時候只有右邊。
type home struct {
	from string // 從哪裡打開的，例如「登入紀錄」。主畫面是空的

	who    who
	at     int    // who 在名單的第幾個，他不見的時候選旁邊的
	org    string // 只看哪個組織，空的是全部
	find   input
	typing bool   // 正在打要找的字
	right  bool   // 窄畫面現在看的是右邊
	sought bool   // 這個人是找出來的，不是照名單往下走到的
	fixed  *fixed // 剛處理好一個人，見 goOn

	first int // 名單最上面是第幾列
	line  int // 選到的人在名單的第幾行。更新之後還是放在這一行，眼睛才不用重新找
	down  int // 右邊往下捲了幾行
	tall  int // 右邊上次畫的時候有幾行高
	long  int // 內容總共幾行

	// 右邊的內容，資料或選的人變了才重算
	view    *desk.View
	viewErr error
	changes []store.Audit // 最近誰改過他，只有系統管理員看得到
	of      *desk.Board
	shown   who
}

func newHome() *home { return &home{find: newInput("")} }

// home 是最下面那一層的主畫面。連不到 LDAP 的時候沒有，是 nil。
func (m *model) home() *home {
	h, _ := m.stack[0].(*home)
	return h
}

// openPerson 打開一個人，疊在現在這一頁上面，Esc 就回來。
func (m *model) openPerson(uid, from string) tea.Cmd {
	h := &home{from: from, find: newInput(""), who: who{uid: uid}}
	h.settle(m, h.list(m))
	m.push(h)
	return nil
}

// list 是名單上現在有誰。找人的時候找全部的組織，不在現在這個組織的放最後面，不然會以為沒有這個人。
func (h *home) list(m *model) []desk.Item {
	q := h.find.Value()
	var here, others []desk.Item
	for _, i := range m.people {
		switch {
		case h.from != "":
			if i.UID == h.who.uid && (h.who.org == "" || i.Org == h.who.org) {
				here = append(here, i)
			}
		case !i.Match(q):
		case h.org == "" || i.Org == h.org:
			here = append(here, i)
		case q != "":
			others = append(others, i)
		}
	}
	place := func(i desk.Item) int {
		return slices.IndexFunc(m.cfg.Orgs, func(o config.Org) bool { return o.ID == i.Org })
	}
	slices.SortStableFunc(others, func(a, b desk.Item) int { return place(a) - place(b) })
	return append(here, others...)
}

// refresh 在名單變了之後，讓選到的還是同一個人。
func (h *home) refresh(m *model) tea.Cmd {
	list := h.list(m)
	h.settle(m, list)
	h.first = h.row(m, list) - h.line
	h.goOn(m)
	return nil
}

func (h *home) settle(m *model, list []desk.Item) {
	is := func(same func(desk.Item) bool) bool {
		i := slices.IndexFunc(list, same)
		if i >= 0 {
			h.at = i
		}
		return i >= 0
	}
	switch {
	case len(list) == 0:
		return // 記著原本的人，清掉搜尋之後還是他
	case is(func(i desk.Item) bool { return i.UID == h.who.uid && i.Org == h.who.org }):
	case is(func(i desk.Item) bool { return i.UID == h.who.uid }): // 搬組織了
	case m.dated && h.who.uid != "" && h.find.Value() == "": // 剛建好的人還沒出現，先不要選到別人
		return
	default:
		h.at = max(0, min(h.at, len(list)-1))
	}
	h.choose(list, h.at)
}

func (h *home) choose(list []desk.Item, i int) {
	if to := (who{list[i].UID, list[i].Org}); to != h.who {
		h.who, h.down = to, 0
	}
	h.at = i
}

// move 換到上面或下面第 n 個人。
func (h *home) move(m *model, n int) tea.Cmd {
	if list := h.list(m); len(list) > 0 {
		h.settle(m, list)
		h.choose(list, max(0, min(h.at+n, len(list)-1)))
		h.sought = false
	}
	return nil
}

// fixed 是照著「需要處理」往下走的時候，剛做完一件事的那個人。
type fixed struct {
	uid, name string
	at        int
}

// did 在做完一件事、名單還沒更新的時候，記下那個人本來在哪裡。找出來的人不用，他還會想看著那個人。
func (h *home) did(m *model) {
	list := h.list(m)
	if h.from != "" || h.sought || h.find.Value() != "" || h.at >= len(list) || list[h.at].UID != h.who.uid || list[h.at].Part != desk.ForYou {
		return
	}
	h.fixed = &fixed{h.who.uid, cmp.Or(list[h.at].Name, h.who.uid), h.at}
}

// goOn 在那個人真的不用再處理之後，換到「需要處理」的下一個，才不用每次從頭找。要等他看完結果、名單也更新了才換。
func (h *home) goOn(m *model) {
	f := h.fixed
	if f == nil || m.dated || m.top() != h {
		return
	}
	h.fixed = nil
	list := h.list(m)
	left := 0
	for _, x := range list {
		if x.Part != desk.ForYou {
			continue
		}
		if left++; x.UID == f.uid { // 還有別的問題
			return
		}
	}
	switch {
	case h.who.uid != f.uid:
	case left == 0:
		m.say(words.Say(f.name, "處理好了，沒有別人要處理了"))
	default:
		h.choose(list, min(f.at, left-1))
		m.say(words.Say(f.name, fmt.Sprintf("處理好了，還有 %d 個", left)))
	}
}

// person 是選到的人的畫面。沒有選到、或分不出是哪一個的時候是 nil。
func (h *home) person(m *model) *desk.View {
	if m.board == nil || len(h.list(m)) == 0 {
		return nil
	}
	if h.of != m.board || h.shown != h.who {
		h.of, h.shown, h.changes = m.board, h.who, nil
		h.view, h.viewErr = m.board.View(h.who.uid)
		if h.viewErr != nil {
			h.view = nil
		} else if h.view.May.AllLogins {
			h.changes, _ = m.board.Audits(desk.AuditFilter{Target: h.who.uid, Limit: 3}) // 讀不到的話，登入紀錄那裡已經說了
		}
	}
	return h.view
}

func (h *home) press(m *model, k tea.KeyPressMsg) (tea.Cmd, bool) {
	if !h.typing {
		return nil, false
	}
	switch k.String() {
	case "enter", "tab":
		h.typing, h.find.marked = false, false
		h.right = len(h.list(m)) > 0
	case "esc":
		h.clear(m)
	case "up":
		return h.move(m, -1), true
	case "down":
		return h.move(m, 1), true
	default:
		return h.edit(m, k), true
	}
	return nil, true
}

func (h *home) writing() bool { return h.typing }

func (h *home) paste(m *model, s string) tea.Cmd {
	if !h.typing {
		return nil
	}
	return h.edit(m, tea.PasteMsg{Content: s})
}

func (h *home) edit(m *model, msg tea.Msg) tea.Cmd {
	old := h.find.Value()
	cmd := h.find.edit(msg)
	if h.find.Value() != old {
		h.search(m)
	}
	return cmd
}

// seek 是 /：找下一個人。上次找的字還在，但是一打字就換掉。
func (h *home) seek() tea.Cmd {
	h.typing, h.right = true, false
	h.find.mark()
	return nil
}

// search 在要找的字變了之後，從第一個符合的開始看。
func (h *home) search(m *model) {
	h.at, h.first, h.sought = 0, 0, true
	h.settle(m, h.list(m))
}

// clear 是 Esc：不找了，看全部。本來就沒有在找的話，名單不要動。
func (h *home) clear(m *model) {
	h.typing, h.right = false, false
	if h.find.Value() != "" {
		h.find.SetValue("")
		h.search(m)
	}
}

func (h *home) wide(m *model) bool { return m.w >= twoSides }

func (h *home) draw(m *model, w, hgt int) []string {
	out := h.notices(m, w)
	if most := max(hgt/2, 1); len(out) > most { // 原因可能很長，下面還要看得到人
		out = append(out[:most-1], m.look.row(w, Line{Bad, "…"}))
	}
	if m.board == nil {
		if m.ldapErr == nil {
			out = append(out, m.look.row(w, Line{Dim, "讀取中…"}))
		}
		return out
	}
	hgt -= len(out)
	switch {
	case h.from != "":
		out = append(out, h.drawPerson(m, w, hgt)...)
	case h.wide(m):
		left := max(40, min(w*2/5, 76))
		right := min(w-left-3, 100) // 一行太長反而不好讀
		a, b := h.drawList(m, left, hgt, len(out)), h.drawPerson(m, right, hgt)
		gap, rest := m.look.row(3), m.look.row(w-left-3-right)
		for i := range a {
			out = append(out, a[i]+gap+b[i]+rest)
		}
	case h.right:
		out = append(out, h.drawPerson(m, w, hgt)...)
	default:
		out = append(out, h.drawList(m, w, hgt, len(out))...)
	}
	return out
}

// notices 是最上面那幾行：整台 server 的檢查結果，和資料不是最新的時候要說的話。
func (h *home) notices(m *model, w int) []string {
	var out []string
	add := func(k Kind, s string) { out = append(out, m.look.lines(w, text(k, "", s, w))...) }
	old := func(what string) string {
		if m.board == nil {
			return what
		}
		return what + "。下面是 " + words.Clock(m.cfg, m.board.Snap.At, m.o.Now()) + " 的資料"
	}
	switch {
	case !m.desk.Alive() && h.from == "":
		add(Bad, "✗ "+old("和 LDAP 斷線了")+"。按 Enter 重新登入")
	case m.desk.Alive() && m.ldapErr != nil:
		add(Bad, "✗ "+old(m.ldapErr.Error())+"。每 30 秒會再試一次")
	}
	if m.board == nil || h.from != "" {
		return out
	}
	if m.desk.Rights().Admin {
		switch n, now := len(m.findings), m.urgent(); {
		case m.serverErr != nil:
			add(Bad, "✗ 整台 server 沒有檢查完："+m.serverErr.Error())
		case n == 0:
			if h.wide(m) || !h.right { // 窄的畫面只看得到他，沒有問題就不用佔他的地方
				add(Plain, "整台 server 沒有問題")
			}
		default:
			kind, some := Plain, fmt.Sprintf("整台 server 有 %d 個問題", n)
			if now > 0 {
				kind, some = Bad, some+fmt.Sprintf("，%d 個要現在處理", now)
			}
			out = append(out, m.look.row(w, Line{kind, some}, Line{Plain, "  按 "}, Line{Key, "!"}, Line{Plain, " 看"}))
		}
	}
	switch note := m.board.LogNote(); {
	case !m.desk.HasLogins():
		add(Dim, note+"，做的事也不會記進操作紀錄")
	case m.logErr != nil:
		add(Bad, "✗ 登入紀錄讀不到："+m.logErr.Error())
	case note != "":
		add(Bad, "✗ "+note)
	}
	return out
}

func (h *home) drawPerson(m *model, w, hgt int) []string {
	hgt = max(hgt, 1)
	v := h.person(m)
	if v == nil {
		text := "選一個人，這裡會寫他的狀況"
		switch {
		case m.dated:
			text = "讀取中…"
		case h.viewErr != nil && len(h.list(m)) > 0:
			text = h.viewErr.Error()
		case h.from != "":
			text = "名單裡沒有 " + h.who.uid + " 了"
		}
		var out []Line
		for _, l := range Wrap(Clean(text), w) {
			out = append(out, Line{Dim, l})
		}
		return m.fill(m.look.lines(w, out), w, hgt)
	}
	// 登入紀錄放得下幾筆就放幾筆，至少三筆。人名和問題比較重要，不能被擠掉
	var list []Line
	for n := 10; ; n-- {
		list = h.lines(m, v, w, n)
		if len(list) <= hgt || n <= 3 {
			break
		}
	}
	h.tall, h.long = hgt, len(list)
	h.down = max(0, min(h.down, h.long-hgt))
	end := h.down + hgt
	if more := len(list) - end; more > 0 {
		end--
		return append(m.look.lines(w, list[h.down:end]), m.look.row(w, Line{Dim, fmt.Sprintf("↓ 還有 %d 行，按空白鍵往下看", more+1)}))
	}
	return m.fill(m.look.lines(w, list[h.down:]), w, hgt)
}

// lines 是右邊的內容：和 doctor 一樣的那一份，加上只有這裡才有的。
func (h *home) lines(m *model, v *desk.View, w, logins int) []Line {
	show := *v
	if len(v.After.Lines) > 0 && !v.After.Fresh { // 停用很久了，多半都做完了
		show.After.Lines = []string{"停用超過七天了，按 f 可以再看一次"}
	}
	list := Person(&show, m.cfg.Location(), m.o.Now(), w, logins)
	if len(h.changes) > 0 {
		list = append(list, Line{}, Line{Head, "最近的改動，按 H 看全部"})
		actor, _ := auditWide(h.changes, w)
		for _, a := range h.changes {
			list = append(list, Line{Plain, Fit("  "+m.auditText(a, actor, 0), w)})
		}
	}
	if v.May.NoLink != "" {
		list = append(append(list, Line{}), text(Dim, "", v.May.NoLink, w)...)
	}
	return list
}

// page 是空白鍵：右邊往下看一頁，到底了就回到最上面。
func (h *home) page() tea.Cmd {
	last := max(0, h.long-h.tall)
	if h.down >= last {
		h.down = 0
	} else {
		h.down = min(h.down+h.tall-2, last) // 留一點重複的，才接得起來
	}
	return nil
}

// part 是名單的一段，例如「需要處理」。
type part struct {
	title string
	kind  Kind
	from  int // 從名單的第幾個開始
}

// parts 把名單分段。desk 已經照這個順序排好了。
func (h *home) parts(m *model, list []desk.Item) []part {
	var out []part
	for i, x := range list {
		p := part{x.Part.Title(), Head, i}
		switch {
		case h.org != "" && x.Org != h.org:
			p.title = "其他組織：" + m.orgName(x.Org)
		case x.Part == desk.ForYou:
			p.kind = Bad
		}
		if n := len(out); n == 0 || out[n-1].title != p.title {
			out = append(out, p)
		}
	}
	if len(out) == 1 && out[0].title == desk.Rest.Title() { // 沒有別的段，寫「其他人」很奇怪
		out[0].title = "使用者"
	}
	return out
}

func (m *model) orgName(id string) string {
	if o := m.cfg.Org(id); o != nil {
		return o.Name
	}
	return "不在組織裡"
}

// row 是選到的人在名單的第幾列。每一段前面有一個小標題，段和段中間空一行。
func (h *home) row(m *model, list []desk.Item) int {
	n := h.at
	for i, p := range h.parts(m, list) {
		if p.from > h.at {
			break
		}
		if n++; i > 0 {
			n++
		}
	}
	return n
}

func (h *home) drawList(m *model, w, hgt, above int) []string {
	list := h.list(m)
	out := []string{h.drawFind(m, len(list), w, above), m.look.row(w)}
	hgt = max(hgt-len(out), 0)
	if len(list) == 0 {
		return m.fill(append(out, m.look.lines(w, text(Dim, "", h.nobody(m), w))...), w, len(out)+hgt)
	}

	var rows, heads []string // heads 是每一列屬於哪一段的小標題
	all := h.parts(m, list)
	twins, c := twins(list), m.columns(w)
	for n, p := range all {
		if n > 0 {
			rows, heads = append(rows, m.look.row(w)), append(heads, "")
		}
		head := m.look.row(w, Line{p.kind, p.title})
		rows, heads = append(rows, head), append(heads, head)
		end := len(list)
		if n+1 < len(all) {
			end = all[n+1].from
		}
		for i := p.from; i < end; i++ {
			picked := i == h.at && list[i].UID == h.who.uid
			rows, heads = append(rows, h.item(m, list[i], picked, twins[list[i].Name], c, w)), append(heads, head)
		}
	}

	// 選到的一定看得到。最上面那一行一定是小標題，捲到一段的中間也看得出來是哪一段
	at := h.row(m, list)
	h.first = max(at-hgt+1, min(h.first, at-1))
	h.first = max(0, min(h.first, len(rows)-hgt))
	h.line = at - h.first
	shown := slices.Clone(rows[h.first:min(len(rows), h.first+hgt)])
	if len(shown) > 1 && heads[h.first] != "" {
		shown[0] = heads[h.first]
	}
	return m.fill(append(out, shown...), w, len(out)+hgt)
}

// drawFind 是名單最上面那一行。
func (h *home) drawFind(m *model, n, w, above int) string {
	const label, hint = "找人: ", "  Esc 看全部"
	switch q := h.find.Value(); {
	case h.typing && h.find.marked:
		const hint = "  打字就換掉"
		room := min(Width(Clean(q))+1, w-Width(label)-Width(hint))
		return m.look.row(w, slices.Concat([]Line{{Key, label}}, m.typed(h.find, Width(label), above, room), []Line{{Dim, hint}})...)
	case h.typing:
		return m.look.row(w, append([]Line{{Key, label}}, m.typed(h.find, Width(label), above, w-Width(label)-1)...)...)
	case q != "":
		room := min(Width(Clean(q)), w-Width(label)-Width(hint))
		return m.look.row(w, Line{Key, label}, Line{Plain, Fit(Clean(q), room)}, Line{Dim, hint})
	}
	return m.look.row(w, Line{Dim, fmt.Sprintf("%d 個人，按 / 找人", n)})
}

// nobody 是找不到人的時候要說的。說在哪裡找的、接下來可以怎麼辦，不然他會跟真的有帳號的人說沒有這個人。
func (h *home) nobody(m *model) string {
	q := h.find.Value()
	if q == "" {
		return "這裡沒有人"
	}
	where, all := "", len(m.desk.Managed()) == len(m.cfg.Orgs)
	if !all || len(m.cfg.Orgs) == 1 {
		var names []string
		for _, o := range m.desk.Managed() {
			names = append(names, o.Name)
		}
		where = words.Say(words.List(names), "的")
	}
	s := where + "名單裡沒有「" + q + "」。名字可能聽錯了，只打姓再找一次，或問他的帳號。"
	if !all {
		s += words.Say("他是別的組織的話，請他找那邊的", words.Or(m.cfg.Labels.Helpdesk, m.cfg.Labels.Manager), "。")
	}
	return s
}

// twins 是好幾個組織都有人叫的姓名。同一個組織裡的看帳號就分得出來。
func twins(list []desk.Item) map[string]bool {
	in, out := map[string]string{}, map[string]bool{}
	for _, x := range list {
		if org, seen := in[x.Name]; seen && org != x.Org {
			out[x.Name] = true
		}
		in[x.Name] = x.Org
	}
	return out
}

// columns 是名單每一欄多寬。
type columns struct{ name, uid, org int } // org 是 0 的話沒有那一欄

// columns 照最長的姓名和帳號分。兩個都放得下才有組織那一欄；放不下的時候姓名至少有五分之二，
// 不然一個很長的帳號就會讓每個人的姓名都看不到。
// 用全部的人算，不是只用找到的，不然打字的時候欄位會一直跳。
func (m *model) columns(w int) columns {
	const least, most, short = 8, 23, 12 // 狀況最多 12 格。兩欄都最寬的時候，名單最寬 (76 格) 還放得下組織
	longest := Widest(least, m.people, func(x desk.Item) string { return x.Name })
	name, uid := min(longest, most), min(Widest(least, m.people, func(x desk.Item) string { return x.UID }), most)
	org := Width(m.orgName(""))
	for _, o := range m.desk.Managed() {
		org = max(org, Width(o.Name))
	}
	room := w - 2 - 2 - short
	if len(m.desk.Managed()) == 1 || room < name+2+uid+2+org {
		org = 0
	}
	name = min(name, max(least, room-2-uid, room*2/5))
	uid = min(uid, room-2-name)
	if org > 0 {
		room -= 2 + org
	}
	return columns{min(longest, max(name, room-2-uid)), uid, org} // 還有空位的話，把最長的姓名寫完
}

// item 是名單的一列：姓名、帳號、狀況。打電話來的人說的是名字，所以姓名在前面。
// 沒有組織那一欄、又有人同名的時候，組織寫在狀況的位置。
func (h *home) item(m *model, x desk.Item, picked, twin bool, c columns, w int) string {
	out := Fit(Clean(x.Name), c.name) + "  " + Fit(Clean(x.UID), c.uid)
	state, kind := x.Short(), Dim
	if x.Part == desk.ForYou || x.Part == desk.ForOthers {
		kind = Bad
	}
	switch {
	case c.org > 0:
		out += "  " + Fit(m.orgName(x.Org), c.org)
	case twin && state == "":
		state = m.orgName(x.Org)
	}
	if picked {
		return m.look.row(w, Line{Picked, Fit("> "+out+"  "+state, w)})
	}
	return m.look.row(w, Line{Plain, "  " + out + "  "}, Line{kind, state})
}
