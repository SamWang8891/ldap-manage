package desk

import (
	"strings"
	"time"

	"ldapdesk/internal/directory"
	"ldapdesk/internal/dn"
	"ldapdesk/internal/fields"
	"ldapdesk/internal/loginlog"
	"ldapdesk/internal/store"
)

// Column 是名單上除了姓名、帳號、狀態以外的一欄。
type Column struct {
	Key, Label string
	Mono       bool
}

// LastLogin 是「最近登入」那一欄的 Key。
const LastLogin = "last"

// Extra 是名單多出來的欄位，照要先看到的順序，畫面多寬就放幾欄。
type Extra struct {
	Columns []Column
	cells   map[someone][]cell
}

// someone 是名單上的一個人。別的工具可能在兩個組織各建一個同名的帳號，所以要連組織一起認。
type someone struct{ org, uid string }

type cell struct {
	text, sort string
	at         time.Time
}

// Text 是這個人在第 i 欄的字，沒有是空的。時間的那一欄看 At。
func (x *Extra) Text(p Item, i int) string { return x.cell(p, i).text }

// At 是這個人在第 i 欄的時間，不是時間的欄位和沒有的都是零值。
func (x *Extra) At(p Item, i int) time.Time { return x.cell(p, i).at }

func (x *Extra) cell(p Item, i int) cell {
	if row := x.cells[someone{p.Org, p.UID}]; i < len(row) {
		return row[i]
	}
	return cell{}
}

// SortKey 是照第 i 欄排的時候比的字，時間也換成了字。
func (x *Extra) SortKey(p Item, i int) string { return x.cell(p, i).sort }

// Extra 是登入的人在名單上還看得到哪些欄位：最近登入 (看得到登入紀錄的人，這台要有紀錄)、組織 (管兩個以上的)，
// 再來照設定檔的 table，和「表格」那一頁一樣。org 是空的代表全部。
// 只有登入紀錄讀不到的話，少那一欄，其他的照樣回傳，錯誤也一起回傳。
func (b *Board) Extra(org string) (*Extra, error) {
	d, x := b.d, &Extra{cells: map[someone][]cell{}}
	var people []*directory.Person
	for _, p := range b.Snap.People {
		if d.rights.In(p.Org) != None && (org == "" || p.Org == org) {
			people = append(people, p)
		}
	}
	add := func(c Column, of func(p *directory.Person) cell) {
		x.Columns = append(x.Columns, c)
		for _, p := range people {
			key := someone{p.Org, p.UID}
			x.cells[key] = append(x.cells[key], of(p))
		}
	}

	var unread error
	if d.rights.Admin && d.o.Store != nil && !b.LogAt.IsZero() { // 登入紀錄讀不到的時候少這一欄，名單還是要看得到
		last, err := b.lastLogins()
		if unread = err; err == nil {
			add(Column{Key: LastLogin, Label: d.t("最近登入", "Last sign-in")}, func(p *directory.Person) cell {
				if last[p.UID].IsZero() {
					return cell{}
				}
				return cell{at: last[p.UID], sort: last[p.UID].UTC().Format(time.RFC3339)}
			})
		}
	}
	if org == "" && len(d.Managed()) > 1 {
		add(Column{Key: orgColumn, Label: d.t("組織", "Organization")}, func(p *directory.Person) cell {
			if o := d.cfg.Org(p.Org); o != nil {
				return cell{text: o.Name, sort: sameLook(o.Name)}
			}
			return cell{}
		})
	}
	if d.tableAllowed(fields.APerson) != nil {
		return x, unread
	}
	t, err := d.table(b.Snap, TableQuery{Of: fields.APerson, Org: org})
	if err != nil {
		return nil, err
	}
	rows := map[string]TableRow{}
	for _, r := range t.Rows {
		rows[dn.Key(r.DN)] = r
	}
	for i, c := range t.Columns {
		switch strings.ToLower(c.Key) {
		case "uid", "displayname", orgColumn, stateColumn: // 名單本來就有
			continue
		}
		add(Column{Key: c.Key, Label: c.Label, Mono: c.Mono}, func(p *directory.Person) cell {
			r, ok := rows[dn.Key(p.DN)]
			if !ok {
				return cell{}
			}
			return cell{text: d.cfg.Lang.Join(r.Say[i]), sort: r.sort[i]}
		})
	}
	return x, unread
}

// lastLogins 是每個人最近一次登入成功，帳號 → 時間。有的服務用 email 登入，兩個都算。
func (b *Board) lastLogins() (map[string]time.Time, error) {
	list, err := b.d.o.Store.LoginTallies(store.LoginQuery{What: loginlog.OK})
	if err != nil {
		return nil, err
	}
	named := map[string]time.Time{}
	for _, t := range list {
		if t.Last.After(named[t.UID]) {
			named[t.UID] = t.Last
		}
	}
	out := map[string]time.Time{}
	for _, p := range b.Snap.People {
		at := named[p.UID]
		if m := named[strings.ToLower(p.Mail)]; p.Mail != "" && m.After(at) {
			at = m
		}
		out[p.UID] = at
	}
	return out, nil
}
