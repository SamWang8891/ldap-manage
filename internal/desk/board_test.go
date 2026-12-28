package desk

import (
	"slices"
	"strings"
	"testing"

	"ldapdesk/internal/diagnose"
)

func TestPeopleOrder(t *testing.T) {
	item := func(uid string, ids ...diagnose.ID) Item {
		i := Item{UID: uid}
		for _, id := range ids {
			i.Problems = append(i.Problems, diagnose.Problem{ID: id, Short: string(id)})
		}
		return i
	}
	theirs := func(i Item) Item { i.Ask = "系統管理員"; return i }
	list := []Item{ // 照帳號
		item("a.disabled", diagnose.Disabled), item("b.ok"), item("c.name", diagnose.MissingName), item("d.none", diagnose.NoService),
		item("e.lock", diagnose.Locked, diagnose.MissingName), item("f.half", diagnose.HalfDisabled), item("g.lock", diagnose.Locked), item("h.ok"),
		theirs(item("i.class", diagnose.MissingClass)), theirs(item("j.half", diagnose.HalfDisabled)),
	}
	waiting := item("k.wait", diagnose.MustChange)
	waiting.Problems[0].Waiting = true
	list = append(list, waiting)
	for i := range list {
		list[i].Part = list[i].part()
	}
	slices.SortStableFunc(list, Item.compare)
	var got []string
	for _, i := range list {
		got = append(got, i.UID)
	}
	if s := strings.Join(got, " "); s != "f.half e.lock g.lock c.name j.half i.class k.wait b.ok d.none h.ok a.disabled" {
		t.Errorf("順序是 %s", s)
	}
}

func TestMatch(t *testing.T) {
	yi := Item{Find: sameLook("yj.chen\n陳怡君\nyi-jun@example.org")}
	amy := Item{Find: sameLook("amy.wang\nAmy Wang\n")}
	for _, x := range []struct {
		q       string
		yi, amy bool
	}{
		{"", true, true}, {"  ", true, true},
		{"怡君", true, false}, {"陳 怡君", true, false}, {" 陳　怡君 ", true, false}, {"怡君 陳", true, false}, {"陳小明", false, false},
		{"YJ.Chen", true, false}, {"ｙｊ．ｃｈｅｎ", true, false}, {"yi-jun@example.org", true, false},
		{"Wang Amy", false, true}, {"amy w", false, true}, {"amy.wang amy", false, true}, {"chen amy", false, false},
		{"chen陳", false, false},                                                                                  // 帳號和姓名接在一起的地方不能算
		{"yi-jun", true, false}, {"@example.org", true, false}, {"example", false, false}, {"org", false, false}, // 網域大家都一樣
	} {
		if a, b := yi.Match(x.q), amy.Match(x.q); a != x.yi || b != x.amy {
			t.Errorf("找 %q：陳怡君 %v、Amy %v，應該是 %v、%v", x.q, a, b, x.yi, x.amy)
		}
	}
}
