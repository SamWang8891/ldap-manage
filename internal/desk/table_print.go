package desk

import (
	"ldapdesk/internal/directory"
	"ldapdesk/internal/dn"
	"ldapdesk/internal/fields"
)

// Paper 是一筆資料印出來的樣子：設定檔要顯示的欄位裡，有值的那些。密碼不會在上面。
type Paper struct {
	Name  string
	DN    string
	Off   bool // 停用中
	Parts []PaperPart
}

type PaperPart struct {
	Title string
	Lines []PaperLine
}

type PaperLine struct {
	Label string
	Say   []string
}

// Papers 準備要印的資料，照 dns 的順序。中間已經刪掉的跳過。
func (d *Desk) Papers(dns []string) ([]Paper, error) {
	snap, err := d.rawAllowed(nil)
	if err != nil {
		return nil, err
	}
	if len(dns) > MostAtOnce {
		return nil, wrongInput("pick", "一次最多列印 %d 筆，請縮小範圍", "You can print up to %d entries at a time. Narrow the list", MostAtOnce)
	}
	schema, err := d.schemaOf()
	if err != nil {
		return nil, err
	}
	world, err := d.world(snap)
	if err != nil {
		return nil, err
	}
	t := &tabling{d: d, snap: snap, world: world}
	var out []Paper
	for _, x := range dns {
		if _, err := dn.Norm(x); err != nil { // 網址是別人打的
			continue
		}
		e, err := d.conn.Entry(x, "*", "+")
		if directory.Is(err, directory.NotFound) {
			continue
		}
		if err != nil {
			return nil, err
		}
		out = append(out, t.paper(schema, e))
	}
	if len(out) == 0 {
		return nil, refuse(NotFound, "找不到這筆資料，可能剛刪除", "Entry not found. It may have just been deleted")
	}
	return out, nil
}

func (t *tabling) paper(schema *fields.Schema, e *directory.Entry) Paper {
	name := RawName(e.DN)
	sort := fields.SortOf(e.All("objectClass"), name)
	show := fields.Chosen(t.d.cfg, sort)
	if len(show) == 0 {
		show = fields.Everything(t.d.cfg.Lang, sort)
	}
	p := Paper{Name: name, DN: e.DN}
	if x := t.snap.ByDN(e.DN); x != nil {
		p.Name, p.Off = who(x), off(x, t.d.o.Now())
	}
	for _, s := range schema.Layout(sort, show) {
		part := PaperPart{Title: s.Title}
		for _, f := range s.Fields {
			values := e.All(f.Attr())
			if hush(f) || len(values) == 0 {
				continue
			}
			say := t.say(f, values)
			if len(say) == 0 || f.Kind == fields.Switch && !on(f, t.world, values) {
				continue
			}
			part.Lines = append(part.Lines, PaperLine{f.Label, say})
		}
		if len(part.Lines) > 0 {
			p.Parts = append(p.Parts, part)
		}
	}
	return p
}
