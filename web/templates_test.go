package web_test

import (
	"bytes"
	"html/template"
	"io/fs"
	"path"
	"strings"
	"testing"
	"unicode"

	"ldapdesk/internal/lang"
	"ldapdesk/internal/web"
	"ldapdesk/internal/words"
	assets "ldapdesk/web"
)

func pagesIn(t *testing.T, l lang.Lang, site string) web.Pages {
	t.Helper()
	pages, err := web.LoadPages(l, assets.FS, site, template.FuncMap{"pieces": words.Pieces})
	if err != nil {
		t.Fatal(err)
	}
	return pages
}

// 每一頁兩種語言都要讀得懂。
func TestPagesParse(t *testing.T) {
	for _, l := range lang.All {
		for _, site := range []string{"admin", "portal"} {
			files, err := fs.Glob(assets.FS, path.Join("templates", site, "*.html"))
			if err != nil {
				t.Fatal(err)
			}
			if got := len(pagesIn(t, l, site)); got != len(files)-1 { // 少一個 layout.html
				t.Errorf("%v 的 %s 有 %d 頁，應該是 %d 頁", l, site, got, len(files)-1)
			}
		}
	}
}

type some = map[string]any

// 用英文畫，不能有中文；兩種語言填的東西種類都要對，不然畫面上會是 %!d(string=…)。
func TestPagesInEnglish(t *testing.T) {
	back := some{"Name": "Back", "URL": "/back"}
	field := some{"Name": "name", "Label": "Name", "Value": "x"}
	cell := func(kind string, more some) some {
		c := some{"Key": "k", "ID": "f-k", "Label": "Label", "Input": kind, "Typed": []string{"", "b"}}
		for k, v := range more {
			c[k] = v
		}
		return c
	}
	var days []some
	for range 7 {
		days = append(days, some{"Name": "Day", "Value": "0"})
	}
	editor := some{
		"Adding": []string{"a", "b"}, "Error": "Error", "Back": back, "Hidden": 2, "AllURL": "/all", "Unknown": []string{"a", "b"}, "More": []string{"a"},
		"Classes": []some{{"Name": "a", "Drop": true}}, "Missing": []some{{"Name": "a", "Fields": []string{"b", "c"}}, {"Name": "d"}},
		"Parts": []some{{"Title": "Part", "Cells": []some{
			cell("text", some{"Example": "/bin/bash"}), cell("lines", nil), cell("members", some{"List": "people"}), cell("select", nil), cell("switch", nil),
			cell("week", some{"Days": []string{"Sun"}, "Week": []some{{"Name": "0:00", "Days": days}}}), cell("fixed", some{"Fixed": "Read-only", "Link": back}),
		}}},
	}
	node := some{"Name": "people", "DN": "ou=people", "URL": "/", "Icon": "i-unit", "Kind": some{"Name": "OU"}, "Toggle": "/"}
	level := some{"Name": "people", "DN": "ou=people", "Find": true, "Note": "Note", "Nodes": []some{node}, "Total": "5,000"}
	node["Level"] = some{"Nodes": []some{}}
	entry := some{
		"Title": "people", "Icon": "i-unit", "Kind": some{"Name": "OU"}, "BackURL": "/", "Edit": "/", "Person": back, "Below": some{"Total": "5,000", "Kinds": []string{"Users 3", "Groups 2"}},
		"Path": []some{{"Name": "a"}, {"Name": "b", "On": true}}, "Kinds": []some{{"Name": "a"}, {"Name": "b", "URL": "/"}},
		"Own":   []some{{"Label": "a", "Show": "b", "First": []some{{"Text": "c"}}, "Rest": []some{{"Text": "d"}}, "Files": "/f"}},
		"Parts": []some{},
	}
	place := some{"In": "ou=people", "Q": "x"}
	with := func(base some, more some) some {
		all := some{}
		for _, m := range []some{base, more} {
			for k, v := range m {
				all[k] = v
			}
		}
		return all
	}
	links := []some{{"Name": "a", "URL": "/a"}}
	account := some{
		"Label": "Wiki", "Reader": true, "Off": true, "Half": true, "OffWhen": "Today", "UsedAt": "Today", "LogNote": "Note", "Asked": []string{"a", "b"}, "AsksAll": true, "Blind": []string{"a", "b"},
		"Roles": "admins", "Stored": "SSHA", "Rename": "/r", "Delete": "/d", "Scope": some{"Limited": true}, "Sees": 3, "People": 22, "Mode": "some", "ReadsNT": true,
		"Main": []some{{"Name": "HQ", "People": 1}}, "Others": []some{{"Name": "Wiki", "People": 2}}, "Always": "uid", "ChangeNote": "Note",
		"Fields": []some{{"Name": "Email", "Asked": true, "MaySee": true, "MayChange": true}}, "Undo": "/u", "Same": true, "NoteField": field, "NoteSaved": true, "Back": back,
	}
	step := some{"Text": "Step", "State": "Done"}
	people := some{
		"Full": true, "Q": "x", "Keep": []some{{"Name": "org", "Value": "hq"}}, "CSV": "/csv", "CanCreate": true, "Found": "1 found", "Before": "No match for ", "After": ".",
		"Orgs": []some{{"Name": "HQ", "URL": "/", "On": true}}, "Shows": []some{{"Name": "All", "URL": "/", "On": true, "Count": 2}},
		"Heads": []some{{"Class": "main", "Label": "Name", "URL": "/", "Sort": "ascending"}, {"Class": "own", "Label": "Username", "URL": "/", "Sort": "descending"}},
		"Parts": []some{{"ID": "part-0", "Title": "Users", "Count": 2, "Items": []some{
			{"Name": "Amy Wang", "UID": "amy.wang", "URL": "/", "Status": "Disabled", "Kind": "off", "Off": true, "On": true, "Cells": []some{{"Class": "x", "Text": "HQ"}}}, {"Name": "Bo Li", "UID": "bo.li", "Hidden": true},
		}}},
	}
	log := some{"At": "Dec 29", "Where": "Wiki", "Text": "Wrong password", "Bad": true, "Locks": true, "IP": "192.0.2.1", "Conn": "1", "Who": some{"UID": "x", "Stranger": true}, "URL": "/", "On": true}
	change := some{"At": "Dec 29", "Actor": "admin", "Via": "Web", "Action": "Disable", "Detail": "Detail", "Result": "ok", "Target": some{"Name": "Amy Wang", "UID": "amy.wang", "URL": "/"}, "URL": "/"}
	logs := some{"Title": "Sign-ins", "Filters": 1, "Apps": links, "Whats": links, "Actions": links, "Views": links, "Period": some{"Links": links}, "Note": "Note", "Found": "1 entry", "Whom": "Someone", "Newest": "/", "Older": "/", "Unseen": "Unseen", "CloseURL": "/"}
	who := []some{{"Who": some{"UID": "a"}, "Gone": true, "Broken": true, "Off": true}, {"Group": true, "Who": some{"UID": "b"}}}
	groupNames := some{"Full": true, "Parts": []some{{"ID": "part-1", "Title": "Services", "Count": 1, "Items": []some{{"Name": "Wiki", "CN": "svc-wiki", "Count": 3, "Note": "Note"}}}}}
	copied := some{"ID": "c", "Button": "Copy", "Text": []some{{"Text": "a"}}}
	problem := some{"Title": "Locked", "Facts": []some{{"Name": "Source", "Text": "Wiki"}}, "Detail": []some{{"Text": "a"}}, "Steps": copied,
		"Buttons": []some{{"Name": "Unlock", "Main": true, "Post": true}, {"Name": "Copy", "Copy": "c"}, {"Name": "Open", "URL": "/"}}}
	someone := some{
		"Name": "Amy Wang", "UID": "amy.wang", "Status": "Locked", "Kind": "bad", "Place": "HQ", "BackURL": "/", "Tabs": links, "Buttons": []some{{"Name": "Edit", "URL": "/", "Icon": "edit"}}, "Links": links,
		"Twins": links, "Notes": [][]some{{{"Text": "a"}}}, "Head": problem, "More": []some{problem}, "Fine": []some{{"Text": "a"}}, "After": some{"Open": true, "Lines": [][]some{{{"Text": "a"}}}, "Copy": copied},
		"Result": some{"Title": "Unlocked", "Did": "a", "Notes": [][]some{{{"Text": "a"}}, {{"Text": "b"}}}, "Copy": copied}, "Rows": []some{{"Label": "Email", "Text": "a", "OK": true}}, "Stored": "ARGON2",
		"Services": []some{{"Name": "Wiki", "Has": true, "Broken": true}, {"Name": "VPN", "Locked": true}}, "CanServices": true, "Roles": []some{{"Name": "Dev", "On": true}}, "Role": "Dev", "Same": true, "AdminOnly": "Administrators only", "AskFor": "Ask",
		"Admin": true, "Duties": []string{"a"}, "Sudo": []string{"b"}, "DutyURL": "/", "Failures": "Failures", "Unseen": "Unseen", "LogsURL": "/", "AuditURL": "/", "Found": "1 entry", "Logins": []some{log}, "Audits": []some{change},
		"Chart": some{"Text": "Chart", "Rows": []some{{"Name": "Wiki", "Often": "Every 2 minutes", "Fails": []some{{"X": "1%", "Tip": "a"}}}}, "Locked": []some{{"X": "1%", "Width": "2%", "Tip": "a"}}, "Ticks": []some{{"X": "1%", "Text": "2 PM"}}},
	}

	for _, x := range []struct {
		site, page string
		data       some
	}{
		{"admin", "people", some{"List": people}},
		{"admin", "people", some{"List": with(people, some{"Parts": nil, "NoCreate": "Why", "CanCreate": false}), "Person": with(someone, some{"Tab": ""})}},
		{"admin", "people", some{"List": people, "Person": with(someone, some{"Tab": "", "CanServices": false, "Admin": false, "Logins": nil, "Tabs": nil, "Head": nil, "Chart": nil})}},
		{"admin", "people", some{"List": people, "Person": with(someone, some{"Tab": "services", "Duties": nil, "Sudo": nil})}},
		{"admin", "people", some{"List": people, "Person": with(someone, some{"Tab": "logins"})}},
		{"admin", "people", some{"List": people, "Person": with(someone, some{"Tab": "audit"})}},
		{"admin", "people", some{"List": people, "Person": with(someone, some{"Tab": "fields", "Editor": editor})}},
		{"admin", "people", some{"List": people, "Person": with(someone, some{"Tab": "fields", "Look": some{"Note": "Note", "Hidden": 1, "AllURL": "/all"}})}},
		{"admin", "groups", some{"List": groupNames}},
		{"admin", "groups", some{"List": with(groupNames, some{"Full": false}), "Group": some{"Name": "Wiki", "CN": "svc-wiki", "Section": "Services", "AddURL": "/a", "URL": "/f", "Note": "Note", "Count": "1 member",
			"Members": who, "Admins": some{"CN": "svc-wiki-admin", "Count": "1 member", "Members": who, "AddURL": "/a", "URL": "/f"}}}},
		{"admin", "groups", some{"List": groupNames, "Group": some{"Name": "a", "CN": "a", "NoAdmins": true}}},
		{"admin", "logins", with(logs, some{"Rows": []some{log}, "Period": some{"Links": links, "Wrong": "Wrong"}})},
		{"admin", "logins", with(logs, some{"Rows": []some{log}, "One": log, "Similar": links})},
		{"admin", "logins", with(logs, some{"ByPeople": true, "More": 2, "Visitors": []some{{"Who": back, "Times": 5, "Failed": 1, "Last": "Dec 29", "Apps": "Wiki"}}})},
		{"admin", "audit", with(logs, some{"Rows": []some{change}, "Whom": []string{"Someone"}})},
		{"admin", "audit", with(logs, some{"Rows": []some{change}, "One": with(change, some{"Bad": true}), "Similar": links, "Whom": []string{}})},
		{"admin", "tree", some{"Place": some{}, "Entry": entry, "Top": with(node, some{"Level": level})}},
		{"admin", "tree", some{"Place": some{}, "Entry": with(entry, some{"Editor": editor}), "Top": with(node, some{"Level": level})}},
		{"admin", "tree", some{"Place": place, "InName": "people", "Found": some{"Total": "5", "Nodes": []some{node}}, "ClearURL": "/", "ExportQ": "/"}},
		{"admin", "tree", some{"Place": place, "Error": "Error", "Found": some{}}},
		{"admin", "confirm", some{"Title": "Title", "Changed": true, "Will": []string{"a"}, "Warn": [][]some{{{"Text": "a"}}}, "Button": "Do", "Back": back}},
		{"admin", "fail", some{"Title": "Title", "Back": back}},
		{"admin", "treeexport", some{"What": "What", "LeftOut": "Left out", "Back": back}},
		{"admin", "rename", some{"UID": "zh.xu", "Name": field, "Back": back}},
		{"admin", "schema", some{"Q": "x", "More": false}},
		{"admin", "schema", some{"Count": "1,024", "Classes": links, "Attr": some{"Label": "Label", "Name": "a", "Note": "Note", "Desc": "Desc", "Many": true, "System": true, "Secret": true,
			"Others": []string{"a", "b"}, "Parent": "name", "Must": links, "May": links, "Used": "/u"}}},
		{"admin", "schema", some{"Q": "x", "Attrs": links, "Class": some{"Desc": "Desc", "Kind": "Kind", "Parents": links, "Must": links, "May": links}}},
		{"admin", "treeform", some{"Alert": "Alert", "Will": []string{"a"}, "Warn": [][]some{{{"Text": "a"}}}, "Places": []some{{"Name": "a", "On": true}}, "Back": back}},
		{"admin", "add", some{"Error": "Error", "Back": back, "Members": []some{{"Who": some{"UID": "a"}}}}},
		{"admin", "treeimport", some{"Errors": []string{"a"}, "Back": back}},
		{"admin", "create", some{"Orgs": []some{{"Name": "a"}, {"Name": "b"}}, "UID": field, "Roles": []some{{"Name": "a"}}, "Names": []some{field}}},
		{"admin", "create", some{"Orgs": []some{{"Name": "a"}}, "UID": field}},
		{"admin", "again", some{"URL": "/"}},
		{"admin", "table_change", some{"Now": []some{{"Text": "a", "Count": "3 users"}}, "Hows": []some{{"Name": "a"}}, "Cell": cell("text", nil), "Mine": true, "Count": "3 users", "Back": back}},
		{"admin", "login", some{"Orgs": []some{{"Name": "a"}}, "Field": "uid", "Focus": "uid", "Rescue": true}},
		{"admin", "print", some{"Back": back, "At": "Dec 29", "Who": "admin", "Papers": []some{{"Name": "a", "Off": true}}}},
		{"admin", "fields", some{"Editor": editor, "Kept": "Kept"}},
		{"admin", "edit", some{"Names": []some{field, field, field}, "Same": "names", "Rename": "/r", "Services": "/s", "Move": links, "Lost": true, "CanDuties": true, "Back": back}},
		{"admin", "edit", some{"Names": []some{field}, "Same": "", "Move": links, "Back": back}},
		{"admin", "file", some{"Cell": some{"Label": "Photo"}, "Files": []some{{"Image": true, "About": "About"}}, "Back": back}},
		{"admin", "file", some{"Cell": some{"Label": "Photo"}, "Back": back}},
		{"admin", "import_done", some{"Sends": []some{{"Who": "a", "Text": "b"}}, "Bad": []some{{"Name": "a", "Why": "b", "URL": "/"}}, "More": "More", "Notes": [][]some{{{"Text": "a"}}}, "Back": back}},
		{"admin", "import", some{"Made": links, "Wrong": []some{{"Line": 3, "Who": "a", "Where": "b", "Why": "c"}}, "Lines": "3 lines", "Text": "x", "Example": "a,b", "Most": 200, "Back": back,
			"Columns": []some{{"Name": "a", "Need": true}, {"Name": "b"}}}},
		{"admin", "import", some{"Most": 200, "Back": back}},
		{"admin", "service", account},
		{"admin", "service", with(account, some{"Off": false, "ReadsNT": false, "Scope": some{"Limited": false}})},
		{"admin", "services", some{"Wrong": []some{{"Label": "a", "Wrong": "b"}}, "LogNote": "Note", "Limited": true,
			"Rows": []some{{"Title": "a", "Name": "b", "Reader": true, "Off": true, "Half": true, "Stored": "SSHA"}}}},
		{"admin", "server", some{"Total": "Total", "Parts": []some{{"Title": "a", "Findings": []some{{"Title": "a", "ID": "x"}}}}, "LogNote": "Note", "Checked": []string{"a"}, "Never": "Never", "Stored": "Stored"}},
		{"admin", "report", some{"Err": []some{{"Text": "a"}}, "Again": "/a", "Steps": []some{step}, "Back": back, "Fields": "/f", "Create": true, "Once": true,
			"Send": some{"Title": "a", "Until": "Dec 29", "Text": "a", "Link": "b"}, "Fill": []some{{"Name": "a", "Value": "b", "Mono": true}}}},
		{"admin", "report", some{"Notes": [][]some{{{"Text": "a"}}}, "Undo": "/u", "Fine": "Fine", "Steps": []some{step}, "Back": back}},
		{"admin", "host", some{"Name": field, "About": field, "Home": field, "Place": field, "Group": with(field, some{"Value": ""}), "Back": back}},
		{"admin", "treenew", some{"Kinds": links, "Parent": "ou=people", "Classes": []string{"a"}, "Back": back}},
		{"admin", "treenew", some{"Parent": "ou=people", "Name": field, "Named": links, "From": "a", "Kept": "a, b", "Editor": some{}, "Back": back}},
		{"admin", "treenew", some{"Parent": "ou=people", "Name": field, "Editor": some{}, "Back": back}},
		{"admin", "samba", some{"Domains": []some{{"Name": "a", "Used": 1, "Delete": "/d"}, {"Name": "b", "Used": 0}}, "Hosts": []some{{"Name": "a", "Place": "b", "About": "c"}}}},
		{"admin", "samba", some{}},
		{"admin", "serviceform", some{"New": true, "Group": "", "Secret": field, "Back": back}},
		{"admin", "password", some{"Link": "/l", "Fresh": field, "Again": field, "Back": back}},
		{"admin", "small", some{"Fields": []some{field}, "Back": back}},

		{"portal", "message", some{"Title": "Title", "Text": []string{"a"}}},
		{"portal", "ready", some{"Person": "Amy", "Services": links, "Places": links, "Home": "https://password.example.org", "Org": "HQ"}},
		{"portal", "keys", some{"Keys": []some{{"Name": "a"}, {"Name": "b"}}, "Key": some{}, "Called": some{}, "Full": "", "Idle": "10 minutes"}},
		{"portal", "keys", some{"Key": some{}, "Called": some{}, "Full": "", "Idle": "10 minutes"}},
		{"portal", "start", some{"Ask": "Ask"}},
		{"portal", "login", some{"Orgs": links, "Org": some{}}},
		{"portal", "setpassword", some{"Person": "Amy"}},
		{"portal", "delete", some{"Twin": true, "Key": some{"Name": "a"}, "Admin": "administrator"}},
		{"portal", "password", some{"MustChange": true, "Note": some{"Password": true}, "Places": links}},
		{"portal", "password", some{"MustChange": false, "Note": some{}, "Places": links, "Services": links, "Unlocker": "manager"}},
		{"portal", "lock", some{"Problem": "x", "Text": links, "Field": some{}, "Keys": 2}},
	} {
		for _, l := range lang.All {
			page := pagesIn(t, l, x.site)[x.page]
			// 外框裡的小塊要的資料不一樣，這裡只看每一頁自己的字
			for _, name := range []string{"advanced", "copy", "members", "note", "show", "whose", "stale", "doors", "key"} {
				if page.Lookup(name) == nil || x.site == "admin" && name == "key" { // admin 的 key 是 editor.html 的
					continue
				}
				template.Must(page.Parse(`{{define "` + name + `"}}{{""}}{{end}}`)) // 整個空的不會蓋掉原本的
			}
			var b bytes.Buffer
			if page.Lookup("title") != nil {
				if err := page.ExecuteTemplate(&b, "title", x.data); err != nil {
					t.Errorf("%s：%v", x.page, err)
				}
			}
			if err := page.ExecuteTemplate(&b, "main", x.data); err != nil {
				t.Errorf("%s：%v", x.page, err)
				continue
			}
			for line := range strings.Lines(b.String()) {
				if strings.Contains(line, "%!") || l == lang.EN && strings.ContainsFunc(line, chinese) {
					t.Errorf("%v 的 %s：%s", l, x.page, strings.TrimSpace(line))
				}
			}
		}
	}
}

// chinese 是中文字，和只有中文才用的標點。
func chinese(r rune) bool {
	return unicode.Is(unicode.Han, r) || r >= 0x3000 && r <= 0x303f || r >= 0xff00 && r <= 0xffef
}
