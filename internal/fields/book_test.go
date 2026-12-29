package fields

import (
	"slices"
	"testing"

	"ldapdesk/internal/lang"
)

func TestBook(t *testing.T) {
	b := NewBook(lang.ZH, []string{
		"( 2.5.4.41 NAME 'name' EQUALITY caseIgnoreMatch SYNTAX 1.3.6.1.4.1.1466.115.121.1.15{32768} )",
		"( 2.5.4.4 NAME ( 'sn' 'surname' ) DESC 'RFC2256: last (family) name(s)' SUP name )",
		"( 1.1.1.1.0 NAME 'uidNumber' DESC 'An integer' EQUALITY integerMatch SYNTAX 1.3.6.1.4.1.1466.115.121.1.27 SINGLE-VALUE )",
		"( 2.5.18.1 NAME 'createTimestamp' EQUALITY generalizedTimeMatch SYNTAX 1.3.6.1.4.1.1466.115.121.1.24 SINGLE-VALUE NO-USER-MODIFICATION USAGE directoryOperation )",
		"( 9.9.9 NAME 'odd' SYNTAX 9.9.9.1 )",
		"( 2.5.4.35 NAME 'userPassword' EQUALITY octetStringMatch SYNTAX 1.3.6.1.4.1.1466.115.121.1.40{128} )",
	}, []string{
		"( 2.5.6.0 NAME 'top' DESC 'top of the superclass chain' ABSTRACT MUST objectClass )",
		"( 2.5.6.6 NAME 'person' DESC 'RFC2256: a person' SUP top STRUCTURAL MUST sn MAY userPassword )",
		"( 9.9.1 NAME 'child' SUP person MAY odd )",
		"( 9.9.2 NAME 'extra' SUP top AUXILIARY MUST uidNumber )",
	})
	sn := b.Attr("SURNAME")
	if sn == nil || sn.Name != "sn" || sn.Label != "姓" || sn.Format != "文字" || !sn.Many || sn.Parent != "name" || sn.OID != "2.5.4.4" || !slices.Equal(sn.Others, []string{"surname"}) {
		t.Errorf("sn = %+v", sn)
	}
	if n := b.Attr("uidNumber"); n.Many || n.Format != "整數" || n.System {
		t.Errorf("uidNumber = %+v", n)
	}
	if !b.Attr("createTimestamp").System || !b.Attr("userPassword").Secret || b.Attr("odd").Format != "9.9.9.1" || b.Attr("odd").Label != "" || b.Attr("nothing") != nil {
		t.Error("系統的、密碼、不認得的格式和沒有的欄位")
	}
	c := b.Class("CHILD") // 沒寫種類的就是 STRUCTURAL
	if c == nil || c.Kind != Structural || !slices.Contains(c.Must, "sn") || !slices.Equal(c.May, []string{"odd", "userPassword"}) {
		t.Errorf("child = %+v", c)
	}
	if b.Class("extra").Kind != Auxiliary || b.Class("top").Kind != Abstract || b.Class("nothing") != nil {
		t.Error("種類不對")
	}
	if must, may := b.Users("surname"); !slices.Equal(must, []string{"child", "person"}) || len(may) != 0 {
		t.Errorf("一定要有 sn 的 = %v %v", must, may)
	}
	if must, may := b.Users("userPassword"); len(must) != 0 || !slices.Equal(may, []string{"child", "person"}) {
		t.Errorf("可以有 userPassword 的 = %v %v", must, may)
	}
	attrs, classes := b.Find("name")
	if len(attrs) != 2 || attrs[0].Name != "name" || attrs[1].Name != "sn" || len(classes) != 0 { // sn 只有說明裡有
		t.Errorf("找 name = %+v %+v", attrs, classes)
	}
	if attrs, _ := b.Find("姓"); len(attrs) != 1 || attrs[0].Name != "sn" {
		t.Errorf("用中文找 = %+v", attrs)
	}
	if _, classes := b.Find("person"); len(classes) != 1 || classes[0].Name != "person" {
		t.Errorf("找 person = %+v", classes)
	}
}
