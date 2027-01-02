package portal

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"encoding/pem"
	"fmt"
	"html"
	"regexp"
	"slices"
	"strings"
	"sync"
	"testing"

	"golang.org/x/crypto/ssh"

	"ldapdesk/internal/config"
	"ldapdesk/internal/directory"
	"ldapdesk/internal/labtest"
	"ldapdesk/internal/sshkey"
)

// pubKey 是 .pub 檔裡的那一行，沒有註解。
func pubKey(t *testing.T, public any) string {
	t.Helper()
	p, err := ssh.NewPublicKey(public)
	if err != nil {
		t.Fatal(err)
	}
	return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(p)))
}

func newEd25519(t *testing.T) string {
	t.Helper()
	k, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return pubKey(t, k)
}

func newRSA(t *testing.T, bits int) string {
	t.Helper()
	k, err := rsa.GenerateKey(rand.Reader, bits)
	if err != nil {
		t.Fatal(err)
	}
	return pubKey(t, &k.PublicKey)
}

func fingerprint(line string) string { return sshkey.Read(line).Fingerprint }

// secretPart 是貼上來的內容裡，出現在頁面或 log 上就算洩漏的那一段。
func secretPart(typed string) string {
	longest := ""
	for _, f := range strings.Fields(typed) {
		if len(f) > len(longest) {
			longest = f
		}
	}
	return longest
}

func TestAddKeys(t *testing.T) {
	l := newLab(t)
	p := l.person("hq")
	b := p.browser()
	b.get("/keys").want(200, "沒有 SSH 金鑰", "新增 SSH 金鑰")

	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	l.ok(err)
	ed, ec, long, wrapped := newEd25519(t), pubKey(t, &k.PublicKey), newRSA(t, 3072), newEd25519(t)
	var stored []string
	for _, x := range []struct{ name, typed, stored, shown, detail string }{
		{"前後多了空白和換行", "\r\n  " + ed + "   me@laptop \r\n", ed + " me@laptop", "me@laptop", "ed25519 " + fingerprint(ed)},
		{"沒有註解的用指紋當名字", ec, ec, "ecdsa-sha2-nistp256 " + fingerprint(ec), ""},
		{"註解有空白", long + " my old  desktop", long + " my old desktop", "my old desktop", "rsa 3072 " + fingerprint(long)},
		{"從終端機複製，斷成兩行", wrapped[:40] + "\n" + wrapped[40:] + " wrapped", wrapped + " wrapped", "wrapped", "ed25519 " + fingerprint(wrapped)},
	} {
		a := b.follow(b.post("/keys", "key", x.typed).wantTo("/keys")).want(200, "已新增 SSH 金鑰："+x.shown+" 通常立即生效。無法登入主機時，請稍後重試", x.shown+" "+x.detail).without("建議刪除", "沒有 SSH 金鑰")
		if a.title != "已新增 SSH 金鑰："+x.shown+" - SSH 金鑰 - 我的帳號" {
			t.Errorf("%s：標題是 %q", x.name, a.title)
		}
		stored = append(stored, x.stored)
		if got := p.all("sshPublicKey"); !slices.Equal(got, stored) {
			t.Errorf("%s：LDAP 裡是 %q", x.name, got)
		}
		if want := `msg="新增 SSH 金鑰" uid=` + p.uid + " org=hq ip=" + b.ip + " key=" + fingerprint(x.stored) + "\n"; !strings.Contains(l.logged(), want) {
			t.Errorf("%s：log 裡沒有 %s\n%s", x.name, want, l.logged())
		}
	}
	b.get("/keys").want(200, "me@laptop", "my old desktop").without("已新增") // 只說一次
}

func TestKeysNotTaken(t *testing.T) {
	l := newLab(t)
	mine, theirs := newEd25519(t), newEd25519(t)
	p, other := l.person("hq"), l.person("branch")
	p.set(directory.Add("sshPublicKey", mine+" laptop"))
	other.set(directory.Add("sshPublicKey", theirs+" their-laptop"))
	b := p.browser()
	const private = "這是私鑰，不能提供給任何人。這把金鑰已不安全"
	body := strings.Repeat("Zm9vYmFyU2VjcmV0", 8)
	for _, x := range []struct{ name, typed, text string }{
		{"空白", " \n ", "請貼上 .pub 檔的內容"},
		{"OpenSSH 私鑰", "-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjEA" + body + "\n-----END OPENSSH PRIVATE KEY-----", private},
		{"RSA 私鑰", "-----BEGIN RSA PRIVATE KEY-----\n" + body + "\n-----END RSA PRIVATE KEY-----", private},
		{"PuTTY 的私鑰", "PuTTY-User-Key-File-3: ssh-ed25519\nPrivate-Lines: 1\n" + body, private},
		{"只貼到私鑰的中間", "b3BlbnNzaC1rZXktdjEA" + body, private},
		{"前面有 command=", `command="/bin/sh" ` + newEd25519(t), "金鑰前面不能有 command= 等選項"},
		{"兩行", newEd25519(t) + "\n" + newEd25519(t), "只能有一行，一次一把金鑰"},
		{"一行裡有兩把", newEd25519(t) + " " + newEd25519(t), "只能有一行，一次一把金鑰"},
		{"太弱的 RSA", newRSA(t, 2048), "RSA 只有 2048 位元，安全性不足。請執行 ssh-keygen -t ed25519 產生新的金鑰"},
		{"不收的類型", "ssh-dss AAAAB3NzaC1kc3MAAACBAP" + body, "不支援這種金鑰。請執行 ssh-keygen -t ed25519 產生新的金鑰"},
		{"檔案的位置", "~/.ssh/id_ed25519.pub", "這是檔案路徑，不是內容。請在終端機執行 cat ~/.ssh/id_ed25519.pub，再貼上輸出的那一行"},
		{"沒貼完", newEd25519(t)[:50], "金鑰不完整"},
		{"註解有中文", newEd25519(t) + " 我的筆電", "註解不能用中文"},
		{"從網頁複製，多了看不見的字", newEd25519(t) + "\u200b", "可能含有隱藏字元，請從 .pub 檔重新複製"},
		{"註解太長", newEd25519(t) + " " + strings.Repeat("x", 201), "註解最多 200 個字元"},
		{"自己已經有的，註解不一樣", mine + " desktop", "這把金鑰已在清單中"},
		{"別人已經有的，註解不一樣", theirs + " mine-now", "其他帳號已使用這把金鑰，無法新增。請產生新的金鑰"},
	} {
		a := b.post("/keys", "key", x.typed).want(422, x.text).without(other.uid, "their-laptop")
		if !strings.Contains(a.body, `aria-describedby="key-error" aria-invalid="true" autofocus`) || a.title != "失敗 - SSH 金鑰 - 我的帳號" {
			t.Errorf("%s：錯誤要接到輸入框，標題是 %q", x.name, a.title)
		}
		if loud := strings.Contains(a.body, `class="warning" id="key-error"`); loud != (x.text == private) {
			t.Errorf("%s：只有私鑰要特別大聲", x.name)
		}
		// 看得到自己貼了什麼，才知道要改哪裡。私鑰不行，不管是貼到哪一段
		if part := secretPart(x.typed); strings.Contains(html.UnescapeString(a.body), part) != (x.text != private) || part != "" && strings.Contains(l.logged(), part) {
			t.Errorf("%s：貼的內容有沒有在頁面上弄反了", x.name)
		}
	}
	if got := p.all("sshPublicKey"); !slices.Equal(got, []string{mine + " laptop"}) {
		t.Errorf("都不該收，LDAP 裡變成 %q", got)
	}
	if s := l.logged(); s != "" {
		t.Errorf("沒有改到東西，不用記：%s", s)
	}
}

// 人很多、server 沒有放寬筆數的時候，查不完別人有沒有在用。不能說是連不到，再試幾次都一樣。
func TestTooManyKeys(t *testing.T) {
	l := newLab(t)
	p := l.person("hq")
	for range 2 {
		l.person("hq").set(directory.Add("sshPublicKey", newEd25519(t)))
	}
	limit := func(op string) {
		labtest.Shell(t, `printf 'dn: olcDatabase={1}mdb,cn=config\nchangetype: modify\n`+op+`: olcLimits\nolcLimits: dn.exact="`+p.dn+`" size=1\n' |
			ldapmodify -Q -Y EXTERNAL -H "ldapi://%2Ftmp%2Fldapdesk-lab%2Fldapi"`)
	}
	limit("add")
	t.Cleanup(func() { limit("delete") })
	p.browser().post("/keys", "key", newEd25519(t)).want(503, "金鑰未新增。使用者過多，無法確認其他帳號是否已使用這把金鑰，請聯絡"+l.cfg.Labels.Admin).without("無法連線")
	if len(p.all("sshPublicKey")) != 0 {
		t.Error("不能確定就不要加")
	}
}

// 註解常常每一把都是 me@MacBook，所以可以自己取名字。
func TestNameKey(t *testing.T) {
	l := newLab(t)
	p := l.person("hq")
	b := p.browser()
	one, two := newEd25519(t), newEd25519(t)
	b.follow(b.post("/keys", "key", one+" me@MacBook", "called", " work-laptop ").wantTo("/keys")).want(200, "已新增 SSH 金鑰：work-laptop")
	if got := p.get("sshPublicKey"); got != one+" work-laptop" {
		t.Errorf("LDAP 裡是 %q", got)
	}
	a := b.post("/keys", "key", two, "called", "家裡的筆電").want(422, "名稱只能有英文、數字和一般符號，例如 work-laptop")
	if !strings.Contains(html.UnescapeString(a.body), two+"</textarea>") || !strings.Contains(a.body, `value="家裡的筆電"`) || !strings.Contains(a.body, `aria-describedby="called-error called-hint" aria-invalid="true" autofocus`) {
		t.Errorf("兩格都要留著，錯誤接到名字那一格\n%s", a.body)
	}
	// 兩把叫一樣的名字，刪的時候要提醒他
	b.post("/keys", "key", two, "called", "work-laptop").wantTo("/keys")
	ask := "/keys/delete?id=" + sshkey.Read(two+" work-laptop").ID()
	b.get(ask).want(200, "還有另一把同名的「work-laptop」，請先比對 SHA256 指紋", "電腦遺失時，請一併變更密碼，並立即通知系統管理員")
	p.set(directory.Delete("sshPublicKey", one+" work-laptop"))
	b.get(ask).want(200, "刪除 SSH 金鑰？").without("同名")
}

// 貼到私鑰的那一把，如果已經在清單裡，它還能登入每一台主機。要說出是哪一把。
func TestLeakedKey(t *testing.T) {
	l := newLab(t)
	p := l.person("hq")
	b := p.browser()
	_, secret, err := ed25519.GenerateKey(rand.Reader)
	l.ok(err)
	block, err := ssh.MarshalPrivateKey(secret, "")
	l.ok(err)
	typed := string(pem.EncodeToMemory(block))
	b.post("/keys", "key", typed).want(422, "這是私鑰，不能提供給任何人。這把金鑰已不安全，請產生新的金鑰").without("清單中")

	p.set(directory.Add("sshPublicKey", newEd25519(t)+" other"))
	b.post("/keys", "key", typed).want(422, "若在清單中請一併刪除").without("剛才貼上的私鑰")

	p.set(directory.Add("sshPublicKey", pubKey(t, secret.Public())+" old-laptop"))
	a := b.post("/keys", "key", typed, "called", "x").want(422, "就是清單中的「old-laptop」。請先刪除，產生新的金鑰")
	if !regexp.MustCompile(`old-laptop ed25519 SHA256:\S+ 剛才貼上的私鑰屬於此金鑰，請刪除 刪除`).MatchString(a.text) || strings.Count(a.text, "剛才貼上的私鑰") != 1 {
		t.Errorf("清單裡要標出來是哪一把\n%s", a.text)
	}
	a.without(strings.Split(typed, "\n")[1])
	b.post("/keys", "key", newEd25519(t), "called", typed).want(422, "就是清單中的「old-laptop」").without(strings.Split(typed, "\n")[1]) // 貼錯格也一樣
}

func TestTwentyKeys(t *testing.T) {
	l := newLab(t)
	p := l.person("hq")
	var some []string
	for i := range sshkey.MaxPerPerson - 1 {
		some = append(some, fmt.Sprintf("%s number-%02d", newEd25519(t), i+1))
	}
	p.set(directory.Add("sshPublicKey", some...))
	b := p.browser()
	const full = "已達上限 20 把，請先刪除不用的金鑰"
	b.get("/keys").want(200, "number-19", "新增 SSH 金鑰").without(full)
	last := newEd25519(t)
	b.follow(b.post("/keys", "key", last+" number-20").wantTo("/keys")).want(200, "number-20", full).without(">新增 SSH 金鑰<", "<textarea")
	a := b.post("/keys", "key", newEd25519(t)).want(422, full) // 另一個分頁還開著原本的表單
	const seen = ` role="alert" tabindex="-1" autofocus>`      // 清單很長，沒有輸入框可以停的時候，要停在訊息上才看得到
	if !strings.Contains(a.body, `<p class="error"`+seen+full) {
		t.Error("沒有收，要說出來")
	}
	a = b.post("/keys", "key", "-----BEGIN OPENSSH PRIVATE KEY-----\nZm9v\n-----END OPENSSH PRIVATE KEY-----").want(422, "這是私鑰，不能提供給任何人。這把金鑰已不安全", full)
	if !strings.Contains(a.body, `<p class="warning"`+seen+"這是私鑰") {
		t.Error("放滿了，貼到私鑰還是要大聲說")
	}
	if n := len(p.all("sshPublicKey")); n != 20 {
		t.Errorf("LDAP 裡有 %d 把", n)
	}
	p.set(directory.Add("sshPublicKey", newEd25519(t)+" number-21")) // 用別的工具加的，也要看得到、刪得掉
	b.get("/keys").want(200, "number-21", full)
	id := sshkey.Read(last + " number-20").ID()
	b.follow(b.post("/keys/delete", "id", id).wantTo("/keys")).want(200, "已刪除 SSH 金鑰：number-20", full)
	if n := len(p.all("sshPublicKey")); n != 20 {
		t.Errorf("LDAP 裡有 %d 把", n)
	}
}

// 用 LAM 建的人可能沒有 ldapPublicKey，加第一把的時候一起補上。
func TestKeyClassMissing(t *testing.T) {
	l := newLab(t)
	p := l.person("hq")
	p.set(directory.Delete("objectClass", "ldapPublicKey"))
	b := p.browser()
	for i := range 2 {
		b.follow(b.post("/keys", "key", newEd25519(t)).wantTo("/keys")).want(200, "已新增 SSH 金鑰")
		if n := len(p.all("sshPublicKey")); n != i+1 || !slices.Contains(p.all("objectClass"), "ldapPublicKey") {
			t.Errorf("有 %d 把，objectClass 是 %q", n, p.all("objectClass"))
		}
	}
}

var deleteLink = regexp.MustCompile(`href="/keys/delete\?id=([0-9a-f]{64})&amp;for=[a-z0-9]+" aria-label="刪除 ?([^"]*)"`)

// 私鑰貼到「電腦名稱」，不管公鑰那一格填得對不對，都不能印回頁面，也要說那把不安全了。
func TestPrivateKeyAsName(t *testing.T) {
	l := newLab(t)
	b := l.person("hq").browser()
	const marker = "bWFya2Vy"
	for name, private := range map[string]string{
		"有開頭":   "-----BEGIN OPENSSH PRIVATE KEY----- " + marker,
		"RSA":   "-----BEGIN RSA PRIVATE KEY-----" + marker,
		"PuTTY": "PuTTY-User-Key-File-3: ssh-ed25519 Private-Lines: 1 " + marker,
		"沒有開頭":  "b3BlbnNzaC1rZXktdjEA" + marker,
	} {
		for _, typed := range []string{"", "not a key", newEd25519(t), "/home/me/.ssh/id_ed25519.pub", "-----BEGIN OPENSSH PRIVATE KEY-----\n" + marker} {
			a := b.post("/keys", "key", typed, "called", private).want(422, "這是私鑰，不能提供給任何人。這把金鑰已不安全").without(marker)
			if strings.Count(a.body, `class="warning"`) != 1 || strings.Contains(a.body, "ssh-ed25519 AAAA") && !strings.Contains(a.body, `placeholder="ssh-ed25519 AAAA…"`) {
				t.Errorf("%s，公鑰是 %.10q：%s", name, typed, a.text)
			}
		}
	}
	// 只貼到中間的一段，看不出來是什麼，也不要放回去
	b.post("/keys", "key", "not a key", "called", strings.Repeat("Ab1/", 15)).want(422, "這不是 SSH 金鑰").without("Ab1/")
	p := l.person("hq") // 公鑰是對的也不能收，不然會存進去、顯示在清單上
	p.browser().post("/keys", "key", newEd25519(t), "called", strings.Repeat("Ab1/", 15)).want(422, "名稱過長，可能是金鑰的內容").without("Ab1/")
	if len(p.all("sshPublicKey")) != 0 {
		t.Error("不能存進去")
	}
	if a := b.post("/keys", "key", "not a key", "called", "work-laptop").want(422); !strings.Contains(a.body, `value="work-laptop"`) {
		t.Error("一般的名稱要留著")
	}
}

// LDAP 裡有幾個值，清單上就有幾個，都刪得掉。看不懂的不能把內容印出來，那可能是放錯的私鑰。
func TestOddKeys(t *testing.T) {
	l := newLab(t)
	p := l.person("hq")
	hidden := strings.Repeat("Zm9vYmFyU2VjcmV0", 4)
	good, chinese, options := newEd25519(t)+" good", newEd25519(t)+" 我的筆電", `from="10.0.0.1" `+newEd25519(t)+" limited"
	values := []string{
		good,
		"-----BEGIN OPENSSH PRIVATE KEY-----\n" + hidden + "\n-----END OPENSSH PRIVATE KEY-----",
		newRSA(t, 1024) + " old-server",
		options,
		"亂打的 " + hidden,
		chinese,
		newEd25519(t) + ` <b>"x"</b>`,
	}
	p.set(directory.Add("sshPublicKey", values...))
	b := p.browser()
	a := b.get("/keys").want(200,
		"good ed25519 "+fingerprint(good), "無法辨識的內容 建議刪除：這是私鑰，不能提供給任何人", "old-server rsa 1024 SHA256:", "建議刪除：RSA 只有 1024 位元，至少需要 3072 位元",
		"limited ed25519 "+fingerprint(options)+" 建議刪除：金鑰前面不能有 command= 等選項", "無法辨識的內容 建議刪除：不支援的公鑰", "我的筆電 ed25519", `<b>"x"</b> ed25519`)
	a.without(hidden, "10.0.0.1", "亂打的")
	if n := strings.Count(a.text, "建議刪除"); n != 4 {
		t.Errorf("建議刪除 %d 把，應該是 4 把。註解有中文的還能用，不用刪", n)
	}
	links := deleteLink.FindAllStringSubmatch(a.body, -1)
	if len(links) != len(values) {
		t.Fatalf("有 %d 把，但是只有 %d 個刪除", len(values), len(links))
	}
	for i, m := range links {
		if m[1] != sshkey.Read(values[i]).ID() {
			t.Fatalf("第 %d 把的刪除接錯了", i+1)
		}
		ask := b.get("/keys/delete?id="+m[1]).want(200, "刪除 SSH 金鑰？", "使用此金鑰的電腦將無法登入主機", "刪除 取消").without(hidden, "10.0.0.1")
		if name := l.site.keyOf(sshkey.Read(values[i])).Name; !strings.Contains(ask.text, name) || strings.Contains(name, hidden) {
			t.Errorf("要說是哪一把：%s", ask.text)
		}
		if got := p.all("sshPublicKey"); !slices.Equal(got, values[i:]) {
			t.Fatalf("還沒按刪除就變了：剩 %d 把", len(got))
		}
		b.follow(b.post("/keys/delete", "id", m[1]).wantTo("/keys")).want(200, "已刪除 SSH 金鑰：").without(hidden)
		if got := p.all("sshPublicKey"); !slices.Equal(got, values[i+1:]) {
			t.Fatalf("只能刪掉第 %d 把，結果剩 %d 把", i+1, len(got))
		}
	}
	b.get("/keys").want(200, "沒有 SSH 金鑰")
	if s := l.logged(); strings.Count(s, `msg="刪除 SSH 金鑰" uid=`+p.uid) != len(values) || !strings.Contains(s, "key="+fingerprint(good)) || strings.Contains(s, hidden) {
		t.Errorf("每刪一把要有一行，看不懂的不能印內容\n%s", s)
	}
}

func TestDeleteKeyAlreadyGone(t *testing.T) {
	l := newLab(t)
	p, other := l.person("hq"), l.person("hq")
	mine, theirs := newEd25519(t)+" mine", newEd25519(t)+" theirs"
	p.set(directory.Add("sshPublicKey", mine))
	other.set(directory.Add("sshPublicKey", theirs))
	b := p.browser()
	id := sshkey.Read(mine).ID()
	b.follow(b.post("/keys/delete", "id", id).wantTo("/keys")).want(200, "已刪除 SSH 金鑰：mine 現有連線不會中斷", "若金鑰外洩，請立即聯絡系統管理員")
	b.follow(b.post("/keys/delete", "id", id).wantTo("/keys")).want(200, "這把 SSH 金鑰已移除")
	b.follow(b.get("/keys/delete?id="+id).wantTo("/keys")).want(200, "這把 SSH 金鑰已移除")
	b.follow(b.post("/keys/delete", "id", sshkey.Read(theirs).ID()).wantTo("/keys")).want(200, "這把 SSH 金鑰已移除")
	b.follow(b.post("/keys/delete").wantTo("/keys")).want(200).without("已移除")
	if got := other.get("sshPublicKey"); got != theirs {
		t.Error("別人的不能動")
	}
}

// 兩個人同時加同一把，只有一個會成功。
func TestSameKeyAtOnce(t *testing.T) {
	l := newLab(t)
	line := newEd25519(t)
	var people []someone
	var browsers []*browser
	for range 4 {
		p := l.person("hq")
		people, browsers = append(people, p), append(browsers, p.browser())
	}
	var wait sync.WaitGroup
	for i, b := range browsers {
		wait.Go(func() { b.post("/keys", "key", fmt.Sprintf("%s from-%d", line, i)) })
	}
	wait.Wait()
	n := 0
	for _, p := range people {
		n += len(p.all("sshPublicKey"))
	}
	if n != 1 {
		t.Errorf("有 %d 個人放了同一把", n)
	}
}

// 加或刪到一半斷線。還沒寫的說沒做，可能寫了的請他登入之後看清單。
func TestKeyCut(t *testing.T) {
	const not, maybe = "/login?why=cut-post&to=/keys", "/login?why=key-maybe&to=/keys"
	for _, x := range []struct {
		name     string
		add      bool
		at       int // 加：1 看他還能不能用、2 看別人有沒有、3 寫、4 讀回來。刪少了第 2 個
		answered bool
		to       string
		done     bool
	}{
		{"加，還沒開始", true, 1, false, not, false},
		{"加，看別人有沒有", true, 2, true, not, false},
		{"加，沒送到", true, 3, false, maybe, false},
		{"加了，但是沒等到回答", true, 3, true, maybe, true},
		{"加了，讀回來才斷", true, 4, false, maybe, true},
		{"刪，還沒開始", false, 1, false, not, false},
		{"刪，沒送到", false, 2, false, maybe, false},
		{"刪了，但是沒等到回答", false, 2, true, maybe, true},
		{"刪了，讀回來才斷", false, 3, false, maybe, true},
	} {
		t.Run(x.name, func(t *testing.T) {
			var proxy *labtest.Proxy
			l := newLab(t, func(c *config.Config) {
				proxy = labtest.NewProxy(t, c.LDAP.URL)
				c.LDAP.URL = proxy.URL
			})
			p := l.person("hq")
			line := newEd25519(t) + " laptop"
			path, form := "/keys", []string{"key", line}
			if !x.add {
				p.set(directory.Add("sshPublicKey", line))
				path, form = "/keys/delete", []string{"id", sshkey.Read(line).ID()}
			}
			b := p.browser()
			proxy.CutAt(x.at, x.answered)
			a := b.post(path, form...).wantTo(x.to)
			proxy.CutAt(0, false)
			text := "未執行，連線中斷"
			if x.to == maybe {
				text = "連線逾時，無法確認 SSH 金鑰是否已變更。請重新登入後查看清單"
			}
			b.follow(a).want(200, text)
			if has := p.get("sshPublicKey") == line; has != (x.add == x.done) {
				t.Errorf("LDAP 裡有沒有 = %v", has)
			}
			b.login(p, labtest.People).wantTo("/") // 再做一次就好
			if x.add && !x.done || !x.add && !x.done {
				b.post(path, form...).wantTo("/keys")
				if has := p.get("sshPublicKey") == line; has != x.add {
					t.Errorf("再做一次之後，LDAP 裡有沒有 = %v", has)
				}
			}
		})
	}
}

// 只相信讀回來的。沒等到回答不代表沒寫，沒有錯誤也不代表寫進去了。
func TestKeyReadBack(t *testing.T) {
	setup := func(t *testing.T) (*lab, *gate, someone, *browser, string) {
		var proxy *gate
		l := newLab(t, func(c *config.Config) { proxy = newGate(t, c) })
		p := l.person("hq")
		return l, proxy, p, p.browser(), newEd25519(t) + " laptop"
	}
	t.Run("寫了，但是回答很晚才到", func(t *testing.T) {
		_, proxy, p, b, line := setup(t)
		proxy.late(3)
		b.follow(b.post("/keys", "key", line).wantTo("/keys")).want(200, "已新增 SSH 金鑰：laptop")
		if p.get("sshPublicKey") != line {
			t.Error("LDAP 裡沒有")
		}
	})
	t.Run("看別人有沒有的時候等太久，不能確定就不要加", func(t *testing.T) {
		l, proxy, p, b, line := setup(t)
		proxy.late(2)
		b.post("/keys", "key", line).want(503, "金鑰未新增。無法連線到帳號系統，請稍後重試", "SSH 金鑰用於從終端機登入主機")
		if p.get("sshPublicKey") != "" || !strings.Contains(l.logged(), "新增 SSH 金鑰失敗") {
			t.Errorf("不能加，而且要記下來\n%s", l.logged())
		}
	})
	t.Run("寫進去之後馬上被拿掉", func(t *testing.T) {
		l, proxy, p, b, line := setup(t)
		proxy.before(4, func() { p.set(directory.Delete("sshPublicKey")) })
		b.post("/keys", "key", line).want(403, "未變更，請重試").without("已新增")
		if !strings.Contains(l.logged(), "新增 SSH 金鑰失敗") {
			t.Errorf("要記下來\n%s", l.logged())
		}
	})
	t.Run("要寫的時候剛好被停用", func(t *testing.T) {
		_, proxy, p, b, line := setup(t)
		proxy.before(3, func() { p.set(directory.Replace("sambaAcctFlags", "[DU         ]")) })
		b.post("/keys", "key", line).wantTo("/login?why=changed&to=/keys")
		if p.get("sshPublicKey") != "" {
			t.Error("停用的人不能再放 key，不然他還能連主機")
		}
		b.get("/keys").wantTo("/login?to=/keys")
	})
	t.Run("要刪的時候剛好被停用", func(t *testing.T) {
		_, proxy, p, b, line := setup(t)
		p.set(directory.Add("sshPublicKey", line))
		proxy.before(2, func() { p.set(directory.Replace("sambaAcctFlags", "[DU         ]")) })
		b.post("/keys/delete", "id", sshkey.Read(line).ID()).wantTo("/login?why=changed&to=/keys")
	})
}
