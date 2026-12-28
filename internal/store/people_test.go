package store

import (
	"reflect"
	"testing"
	"time"
)

func TestPasswordKinds(t *testing.T) {
	s := temp(t)
	if got, err := s.PasswordKinds(); err != nil || got != nil {
		t.Errorf("還沒看過：%v %v", got, err)
	}
	a := PasswordKind{DN: "uid=a,dc=example,dc=org", Kinds: []string{"ARGON2"}, Changed: noon, Locked: true}
	b := PasswordKind{DN: "uid=b,dc=example,dc=org", Kinds: []string{"MD5", "沒有加密"}} // 不知道什麼時候改的
	for _, list := range [][]PasswordKind{{a, b}, {b}} {                             // 第二次沒有看到 a，就不能再留著
		if err := s.SavePasswordKinds(list); err != nil {
			t.Fatal(err)
		}
		if got, err := s.PasswordKinds(); err != nil || !reflect.DeepEqual(got, list) {
			t.Errorf("得到 %+v %v\n要 %+v", got, err, list)
		}
	}
	if got, _ := s.PasswordKinds(); !got[0].Changed.Equal(time.Time{}) {
		t.Errorf("零值存進去要還是零值，得到 %v", got[0].Changed)
	}
}

func TestDeletedPeople(t *testing.T) {
	s := temp(t)
	first := Deleted{At: noon, By: "admin.wang", DN: "uid=zh.xu,ou=hq,dc=example,dc=org", UID: "zh.xu", Name: "許志豪", Mail: "zh.xu@example.org",
		UIDNumber: 50012, Org: "hq", Groups: []string{"GitLab", "sudo 規則 admins-all"}}
	again := first
	again.At, again.By, again.Groups = noon.Add(time.Minute), "admin.two", []string{"NAS"} // 刪到一半，GitLab 已經移出了
	merged := again
	merged.Groups = []string{"GitLab", "sudo 規則 admins-all", "NAS"}
	next := first
	next.At, next.UIDNumber, next.Groups = noon.Add(time.Hour), 50020, nil // 同一個帳號後來又建了一個，也刪掉了

	for _, x := range []struct {
		put  Deleted
		want []Deleted
	}{{first, []Deleted{first}}, {again, []Deleted{merged}}, {next, []Deleted{next, merged}}} {
		if err := s.WriteDeleted(x.put); err != nil {
			t.Fatal(err)
		}
		if got, err := s.DeletedPeople(); err != nil || !reflect.DeepEqual(got, x.want) {
			t.Errorf("得到 %+v %v\n要 %+v", got, err, x.want)
		}
	}
	if _, err := s.Prune(noon.Add(1000*day), 1); err != nil {
		t.Fatal(err)
	}
	if got, _ := s.DeletedPeople(); len(got) != 2 {
		t.Errorf("這些不能過期，剩 %d 個", len(got))
	}
}
