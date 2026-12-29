package sshkey

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/pem"
	"errors"
	"math/big"
	"regexp"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"

	"ldapdesk/internal/lang"
)

// 都是用 ssh-keygen 真的產生的，私鑰已經丟掉了。sk 的兩把沒有實體的金鑰可以用，是拿 ed 和 ec 的內容組出來的。
const (
	ed      = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIFsuF2FvdZM+8HA5WOC//X8D0KtEj5GzSXhBjOGXFDLb ed@test"
	ed2     = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIKOVkcheIojfK4UaeM9RpXI4WC6K4Cb61rd+x251JROq ed2@test"
	rsa3072 = "ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABgQC1l/zTlIdVUwrefAb9DVDLZVIdoadcen1mnvT/o7XLVjsyZEhQTB84evYirqRkyPwhdTZVHffJ3Gd7BoKkhdelEI+pyUdwLQsfGUrOtyIxvb5duzi1e0hB4fyOF370uIds+hLBJ126T3kmp/QiMCaC26C6u6yg5ZFVmO2JMQ1fQxiT6s8SexJ5T7PzITIqdpoSwv4raqIHHQ3uziZilML1CZtflnOgVmt+5RYBzFLIlZoczi9bY0D08XRnxpxmgoKzv4/VmIGqGOc2wPHrGmU6LC4wQd69f3b/ql3g3M5Vs7THUlye6g47oP8zkRL4BXUd0U8E3XpVDLPF6f+MuANtiTb30XbSHEUnJaP4y1gZoTtoM5EwTUaJu6VYLrSGrCT5UVSqN4wZRzHKKOUuvFZSBu+W3+zvMlOrF+Ex3185Bnq/f3XfaEbmM8Ew8Um6Vqjjzlb2tMf+iWx+rmu5VTp28f+rxZsRsm9yfm1oerVCcdfbA+Ic+lwumZDzK7WkXXc= rsa@test"
	rsa2048 = "ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABAQC9952g7qM8fdeJWH5r69hSq+B7vvXnDZBdCvysN8aGk7eVdblLglTE+2iozp4fG2x3+zvlATlS/SBDymELboRei913opEs9b90hiraMep95NIEd90uJgldcbIFem91VrYHF7Wt0LYiE6+mNssvLVKDb8wPKB5PNcN3t6sURn5F3nTz0tTu0m4AtWbu1f8YOI8EDRFafmOeahG9r1zEbXWvqTWsiv6LyIGqII8XkwbsALFLdZJWeurvuW5V54bOEPuK5ij2pC+SHuHi7FxZ8RDTb82a8JKACo1Gf08Hfeko5IxIdBE61I1ej3ZY2EbORW58ogLflv3GhrylNEsgFoEV rsa2048@test"
	ec256   = "ecdsa-sha2-nistp256 AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTYAAABBBLx++hHi+zWhKdwm0C4khhxNgzmO678Yqz7jZwHMRCf9AtYCetFM8YkNRaLq5byWngsycBBcwY31+lX9/t7cB+s= ec@test"
	ec384   = "ecdsa-sha2-nistp384 AAAAE2VjZHNhLXNoYTItbmlzdHAzODQAAAAIbmlzdHAzODQAAABhBCbgPH3DuW8A/prmkADwQI0nxXGMGPe5QLkJ4dYOf9R22NZSWHFSstFsuZXgEFCpHZVbIvF02OGJoX2tCKCObBzKSQ04khAtnfPYQK3YRt4aI7qIDdDDR5ni158PCNn1dQ== ec384@test"
	ec521   = "ecdsa-sha2-nistp521 AAAAE2VjZHNhLXNoYTItbmlzdHA1MjEAAAAIbmlzdHA1MjEAAACFBAH4xfwqW3a3VUf4ssKFWnysnsdq/GyncC45QN7D8t0XzyqzKUaeJ5NO5llWbdjwdXuZxbsPgrhcz7o8RMnckEMwdAD7GoP5488ucoDX6iJMjSsDhSCo1VjMKEKl0vnOsFn5XLVMUSoIGz9/JHIa7yUUlIVubqA4CAtIfI3w0oxp3YwiRw== ec521@test"
	skEd    = "sk-ssh-ed25519@openssh.com AAAAGnNrLXNzaC1lZDI1NTE5QG9wZW5zc2guY29tAAAAIFsuF2FvdZM+8HA5WOC//X8D0KtEj5GzSXhBjOGXFDLbAAAABHNzaDo= sked@test"
	skEc    = "sk-ecdsa-sha2-nistp256@openssh.com AAAAInNrLWVjZHNhLXNoYTItbmlzdHAyNTZAb3BlbnNzaC5jb20AAAAIbmlzdHAyNTYAAABBBLx++hHi+zWhKdwm0C4khhxNgzmO678Yqz7jZwHMRCf9AtYCetFM8YkNRaLq5byWngsycBBcwY31+lX9/t7cB+sAAAAEc3NoOg== skec@test"
	edCert  = "ssh-ed25519-cert-v01@openssh.com AAAAIHNzaC1lZDI1NTE5LWNlcnQtdjAxQG9wZW5zc2guY29tAAAAIBsYOylbTW1GUWpAsHZNTM02gE4b2QC7mpTqoUpYaJwxAAAAIFsuF2FvdZM+8HA5WOC//X8D0KtEj5GzSXhBjOGXFDLbAAAAAAAAAAAAAAABAAAABG1pbmcAAAAIAAAABG1pbmcAAAAAaVVIgAAAAABrNnwAAAAAAAAAAIIAAAAVcGVybWl0LVgxMS1mb3J3YXJkaW5nAAAAAAAAABdwZXJtaXQtYWdlbnQtZm9yd2FyZGluZwAAAAAAAAAWcGVybWl0LXBvcnQtZm9yd2FyZGluZwAAAAAAAAAKcGVybWl0LXB0eQAAAAAAAAAOcGVybWl0LXVzZXItcmMAAAAAAAAAAAAAADMAAAALc3NoLWVkMjU1MTkAAAAgo5WRyF4iiN8rhRp4z1GlcjhYLorgJvrWt37HbnUlE6oAAABTAAAAC3NzaC1lZDI1NTE5AAAAQOFSj2CuNWzJveUU8K/u5jBjsJw50uaPeyo8+33khEYBVtPxQTOhty23bZIjM2R71SiSjvyHoL/o/f/DaEkqpAo= ed@test"
)

// 指紋和位元數是 ssh-keygen -lf 印出來的。
var good = []struct {
	line, kind  string
	bits        int
	fingerprint string
}{
	{ed, "ssh-ed25519", 256, "SHA256:CBuKupAAG+8qJoELPi5juy0fgFJ81em7F66hEKQGyBM"},
	{rsa3072, "ssh-rsa", 3072, "SHA256:gvVBVS+qEd6/BTj2mNUTcNqIN89FZnE/ca6gM6dfzu4"},
	{ec256, "ecdsa-sha2-nistp256", 256, "SHA256:qvZ7Il+4+efZd3kRQeRar+pwt68xZsw+NjpV+hbCo5w"},
	{ec384, "ecdsa-sha2-nistp384", 384, "SHA256:LANf80vFNa5vMWXgVXNLjc9YN3CQfDYW8caTaT1bOpE"},
	{ec521, "ecdsa-sha2-nistp521", 521, "SHA256:7c04ZdvqBtSoYqzpovDQfDFqbXiQrmjIA2+fyD/la54"},
	{skEd, "sk-ssh-ed25519@openssh.com", 256, "SHA256:MrpgeVPUjkz637vV82l7QnqRXvMib3sKHSO7WpE+t/A"},
	{skEc, "sk-ecdsa-sha2-nistp256@openssh.com", 256, "SHA256:qohBTnBD4vpQIdH4LyFELLfUWPysVjglIZpg/1FZDAQ"},
}

// bare 是拿掉註解的部分。
func bare(line string) string {
	f := strings.Fields(line)
	return f[0] + " " + f[1]
}

// build 組出一把 key：每一段前面是 4 bytes 的長度，第一段是類型。
func build(kind string, fields ...string) string {
	var b []byte
	for _, f := range append([]string{kind}, fields...) {
		b = binary.BigEndian.AppendUint32(b, uint32(len(f)))
		b = append(b, f...)
	}
	return kind + " " + base64.StdEncoding.EncodeToString(b)
}

const e65537 = "\x01\x00\x01"

// rsaOf 組出指定位元數的 RSA 公鑰。最高的位元是 1 的時候前面要補一個 0，不然是負數。
func rsaOf(bits int) string {
	n := new(big.Int).SetBit(big.NewInt(1), bits-1, 1).Bytes()
	if n[0]&0x80 != 0 {
		n = append([]byte{0}, n...)
	}
	return build("ssh-rsa", e65537, string(n))
}

func TestParse(t *testing.T) {
	for _, x := range good {
		t.Run(x.kind, func(t *testing.T) {
			got, err := Parse(x.line + "\n")
			if err != nil {
				t.Fatal(err)
			}
			want := Key{Type: x.kind, Bits: x.bits, Comment: strings.Fields(x.line)[2], Fingerprint: x.fingerprint, Stored: x.line}
			if got != want {
				t.Errorf("得到 %+v，應該是 %+v", got, want)
			}
		})
	}
}

func TestParseTidiesUp(t *testing.T) {
	b64 := strings.Fields(ed)[1]
	modulus := "\x00" + strings.Repeat("\xff", 384)
	for _, x := range []struct{ name, input, stored, comment string }{
		{"沒有註解", bare(ed), bare(ed), ""},
		{"前後和中間多了空白", " \t ssh-ed25519   " + b64 + "   my   work  laptop \r\n\n", "ssh-ed25519 " + b64 + " my work laptop", "my work laptop"},
		{"用 Tab 隔開", "ssh-ed25519\t" + b64 + "\tmy\tkey", "ssh-ed25519 " + b64 + " my key", "my key"},
		{"註解剛好 200 個字", bare(ed) + " " + strings.Repeat("c", 200), bare(ed) + " " + strings.Repeat("c", 200), strings.Repeat("c", 200)},
		{"註解有符號", bare(ed) + ` <me>&"you"=~\$(x)`, bare(ed) + ` <me>&"you"=~\$(x)`, `<me>&"you"=~\$(x)`},
		{"註解裡寫到 private key", bare(ed) + " not my private key", bare(ed) + " not my private key", "not my private key"},
		{"註解裡寫到類型", bare(ed) + " my ssh-ed25519 key", bare(ed) + " my ssh-ed25519 key", "my ssh-ed25519 key"},
		{"後面多了全形空白", ed + "\u3000", ed, "ed@test"},
		// 從終端機複製的，會斷在畫面的邊邊，也常帶到旁邊的字
		{"斷在 key 的中間", ed[:40] + "\n" + ed[40:], ed, "ed@test"},
		{"斷成三行，每行前後有空白", ed[:30] + " \r\n" + ed[30:60] + "\r\n\r\n" + ed[60:] + "\r\n", ed, "ed@test"},
		{"斷在類型後面", strings.Replace(ed, " ", "\n", 1), ed, "ed@test"},
		{"斷在註解前面", bare(ed) + "\ned@test", ed, "ed@test"},
		{"斷在註解中間", ed[:len(ed)-2] + "\n" + ed[len(ed)-2:], ed[:len(ed)-2], "ed@te"},
		{"帶到指令和下一行的提示", "$ cat ~/.ssh/id_ed25519.pub\n" + ed + "\nme@laptop:~$ ", ed, "ed@test"},
		{"沒有註解，帶到指令", "小明 % cat id.pub\n" + bare(ed), bare(ed), ""},
		{"RSA 的數字前面多補了 0", build("ssh-rsa", "\x00"+e65537, "\x00"+modulus) + " x", build("ssh-rsa", e65537, modulus) + " x", "x"},
	} {
		t.Run(x.name, func(t *testing.T) {
			got, err := Parse(x.input)
			if err != nil {
				t.Fatal(err)
			}
			if got.Stored != x.stored || got.Comment != x.comment {
				t.Errorf("存成 %q，註解 %q；應該是 %q，%q", got.Stored, got.Comment, x.stored, x.comment)
			}
		})
	}
}

// english 確認這個錯誤用英文說的時候，沒有漏掉的中文。
func english(t *testing.T, err error) {
	t.Helper()
	if got := lang.EN.Err(err); got == "" || regexp.MustCompile(`[\p{Han}：，。「」（）]`).MatchString(got) {
		t.Errorf("英文是 %q", got)
	}
}

func TestParseRejects(t *testing.T) {
	b64 := strings.Fields(ed)[1]
	n := "\x00" + strings.Repeat("\xff", 384)
	for _, x := range []struct{ name, input, want string }{ // want 是原因裡要有的字
		{"空的", "", "請貼上"},
		{"只有空白", " \r\n\t ", "請貼上"},
		{"亂打", "hello", "這不是 SSH 金鑰"},
		{"很長的亂打", strings.Repeat("x", 9000), "這不是 SSH 金鑰"},
		{"只貼到 key 的中間", ed[30:70], "這不是 SSH 金鑰"},
		{"兩把一起貼，第二行會變成另一把 key", ed + "\n" + ed2, "一行"},
		{"兩把都沒有註解", bare(ed) + "\n" + bare(ed2), "一行"},
		{"兩把，第一把斷成兩行", ed[:40] + "\n" + ed[40:] + "\n" + ed2, "一行"},
		{"斷成兩行，少了後面", ed[:30] + "\n" + ed[30:60], "不完整"},
		{"檔案的位置", "~/.ssh/id_ed25519.pub", "這是檔案路徑，不是內容。請在終端機執行 `cat ~/.ssh/id_ed25519.pub`"},
		{"Windows 的檔案位置", `C:\Users\me\.ssh\id_rsa.pub`, "這是檔案路徑"},
		{"只有檔名", "id_ed25519.pub", "這是檔案路徑"},
		{"指紋", "SHA256:CBuKupAAG+8qJoELPi5juy0fgFJ81em7F66hEKQGyBM", "這是指紋，不是金鑰"},
		{"ssh-keygen -l 印的那一行", "256 SHA256:CBuKupAAG+8qJoELPi5juy0fgFJ81em7F66hEKQGyBM ed@test (ED25519)", "這是指紋，不是金鑰"},
		{"舊的指紋", "MD5:0a:1b:2c:3d:4e:5f:60:71:82:93:a4:b5:c6:d7:e8:f9", "這是指紋，不是金鑰"},
		{"PuTTY 存的公鑰", "---- BEGIN SSH2 PUBLIC KEY ----\nComment: \"me\"\n" + b64 + "\n---- END SSH2 PUBLIC KEY ----", "PuTTYgen"},
		// 主機只看第一把，第二把變成註解。收下的話他會以為兩把都加好了
		{"兩把中間的換行不見了", ed + ed2, "一次一把"},
		{"兩把用空白隔開", bare(ed) + " " + ed2, "一次一把"},
		{"第二把很長", ed + " " + rsa3072, "一次一把"},
		{"前面有 command=", `command="/bin/sh" ` + ed, "command="},
		{"前面有 restrict", "restrict " + ed, "command="},
		{"前面是另一種類型的名字", "ssh-rsa " + ed, "command="},
		{"類型和內容不一樣", "ssh-rsa " + b64 + " x", "不完整"},
		{"內容不是 base64", "ssh-ed25519 " + b64[:len(b64)-4] + "!!!! x", "不完整"},
		{"少了後面一段", "ssh-ed25519 " + b64[:len(b64)-8] + " x", "不完整"},
		{"只有類型", "ssh-ed25519", "不完整"},
		{"後面多了一段", build("ssh-ed25519", strings.Repeat("k", 32), "extra"), "不完整"},
		{"長度不對", build("ssh-ed25519", strings.Repeat("k", 31)), "不完整"},
		{"ecdsa 的點不在曲線上", build("ecdsa-sha2-nistp256", "nistp256", "\x04"+strings.Repeat("k", 64)), "不完整"},
		{"RSA 的數字是負的，OpenSSH 不認", build("ssh-rsa", e65537, strings.Repeat("\x80", 512)), "不完整"},
		{"RSA 的指數是 1，等於沒有加密", build("ssh-rsa", "\x01", n), "不完整"},
		{"DSA", build("ssh-dss", "p", "q", "g", "y"), "不支援這種金鑰。請執行 `ssh-keygen -t ed25519` 產生新的金鑰"},
		{"憑證", edCert, "不支援這種金鑰"},
		{"RSA 1024", rsaOf(1024), "1024"},
		{"RSA 2048", rsa2048, "RSA 只有 2048 位元，安全性不足。請執行 `ssh-keygen -t ed25519` 產生新的金鑰"},
		{"RSA 2048，斷成兩行", rsa2048[:80] + "\n" + rsa2048[80:], "2048"},
		{"RSA 差一個位元", rsaOf(3071), "3071"},
		{"註解有中文", bare(ed) + " 註解", "中文"},
		{"註解 201 個字", bare(ed) + " " + strings.Repeat("c", 201), "200"},
		// 這些在畫面上看不出來，說成「不支援的公鑰」的話，他會以為是 key 的類型不對
		{"從網頁複製，空白變成 NBSP", strings.ReplaceAll(ed, " ", "\u00a0"), "隱藏字元"},
		{"最前面有 BOM", "\ufeff" + ed, "隱藏字元"},
		{"類型後面有零寬空白", strings.Replace(ed, " ", "\u200b ", 1), "隱藏字元"},
		{"內容塞了很多東西", build("sk-ssh-ed25519@openssh.com", strings.Repeat("k", 32), strings.Repeat("a", 9000)), "過長"},
	} {
		t.Run(x.name, func(t *testing.T) {
			k, err := Parse(x.input)
			if err == nil {
				t.Fatal("不能收，卻收了")
			}
			if !strings.Contains(err.Error(), x.want) {
				t.Errorf("原因應該有「%s」，得到：%v", x.want, err)
			}
			if k != (Key{}) {
				t.Error("不收的時候不能有內容")
			}
			english(t, err)
		})
	}
	if _, err := Parse(rsaOf(3072)); err != nil {
		t.Errorf("RSA 剛好 3072 位元可以收：%v", err)
	}
}

func TestPrivateKey(t *testing.T) {
	encode := func(kind string, b []byte, err error) string {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
		return string(pem.EncodeToMemory(&pem.Block{Type: kind, Bytes: b}))
	}
	_, edKey, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	block, err := ssh.MarshalPrivateKey(edKey, "me@laptop")
	if err != nil {
		t.Fatal(err)
	}
	openssh := encode(block.Type, block.Bytes, nil)
	lines := strings.Split(strings.TrimSpace(openssh), "\n")
	body := lines[1 : len(lines)-1]
	pkcs8, err := x509.MarshalPKCS8PrivateKey(edKey)
	pkcs8PEM := encode("PRIVATE KEY", pkcs8, err)
	ec, err := x509.MarshalECPrivateKey(ecKey)

	for name, input := range map[string]string{
		"整個檔案":          openssh,
		"斷在很短的地方":       lines[1][:12] + "\n" + lines[1][12:],
		"換行不見了":         strings.Join(lines, ""),
		"沒有貼到第一行":       strings.Join(body, "\n"),
		"前面自己加上類型":      "ssh-ed25519 " + strings.Join(body, ""),
		"公鑰和私鑰一起貼":      ed + "\n" + openssh,
		"跟在公鑰後面，像是註解":   ed + " " + strings.Join(lines, " "),
		"舊的格式":          encode("EC PRIVATE KEY", ec, err),
		"PKCS #8":       pkcs8PEM,
		"有設密碼的 PKCS #8": strings.ReplaceAll(pkcs8PEM, "PRIVATE", "ENCRYPTED PRIVATE"),
		"PuTTY 的 .ppk":  "PuTTY-User-Key-File-3: ssh-ed25519\nPublic-Lines: 1\nAAAA\nPrivate-Lines: 1\n" + body[1] + "\nPrivate-MAC: 00\n",
		"ssh.com 的格式":   "---- BEGIN SSH2 ENCRYPTED PRIVATE KEY ----\n" + body[1] + "\n---- END SSH2 ENCRYPTED PRIVATE KEY ----",
	} {
		t.Run(name, func(t *testing.T) {
			k, err := Parse(input)
			if !errors.Is(err, ErrPrivateKey) {
				t.Fatal("要認出這是私鑰")
			}
			if k != (Key{}) {
				t.Error("不能把私鑰帶回去")
			}
			if CanShow(input) {
				t.Error("私鑰不能放回輸入框")
			}
			r := Read(input)
			if !errors.Is(r.Problem, ErrPrivateKey) {
				t.Error("LDAP 裡已經有的私鑰也要認出來")
			}
			shown := err.Error() + lang.ZH.Err(r.Problem) + r.Comment + r.Type + r.Fingerprint
			for _, chunk := range strings.Fields(input) {
				if len(chunk) >= 40 && strings.Contains(shown, chunk) {
					t.Error("會顯示在畫面上的欄位裡有私鑰")
				}
			}
		})
	}
}

func TestRead(t *testing.T) {
	for _, x := range good {
		got := Read(x.line)
		want := Key{Type: x.kind, Bits: x.bits, Comment: strings.Fields(x.line)[2], Fingerprint: x.fingerprint, Stored: x.line}
		if got != want {
			t.Errorf("得到 %+v，應該是 %+v", got, want)
		}
	}
	const edPrint = "SHA256:CBuKupAAG+8qJoELPi5juy0fgFJ81em7F66hEKQGyBM"
	// 別的程式寫進去的值，不照我們的規則寫也沒關係，主機看得懂、能用的就不要叫人刪
	for name, stored := range map[string]string{
		"註解有中文":        bare(ed) + " 小明的筆電",
		"註解很長":         bare(ed) + " " + strings.Repeat("c", 500),
		"用 Tab 隔開":     strings.ReplaceAll(ed, " ", "\t"),
		"結尾有換行":        ed + "\r\n",
		"base64 前面多空白": strings.Replace(ed, " ", "    ", 1),
		"兩把黏在同一行":      ed + ed2, // 舊程式會收，主機只看第一把
	} {
		got := Read(stored)
		if got.Problem != nil || got.Fingerprint != edPrint {
			t.Errorf("%s：這把還能用，得到 %+v", name, got)
		}
		if got.Stored != stored {
			t.Errorf("%s：Stored 要和 LDAP 裡的一模一樣，不然刪不掉", name)
		}
	}
	// 要叫人刪的，能看懂多少就顯示多少，他才知道是哪一把
	for _, x := range []struct {
		name, stored, problem, comment, fingerprint string
		bits                                        int
	}{
		{"太弱", rsa2048, "2048", "rsa2048@test", "SHA256:GrWywPf3+VuNvPgZSv0zT947RBmhbymVVltJBxCz2Wo", 2048},
		{"前面有選項", `from="10.0.0.0/8",no-pty ` + ed, "command=", "ed@test", edPrint, 256},
		{"有兩行", ed + "\n" + ed2, "一行", "", "", 0},
		{"DSA", build("ssh-dss", "p", "q", "g", "y") + " old", "不支援的公鑰", "", "", 0},
		{"壞掉的", "ssh-ed25519 AAAA1 laptop", "不完整", "", "", 0},
		{"空的", "", "不支援的公鑰", "", "", 0},
		{"不是文字", "\xff\xfe\x00", "不支援的公鑰", "", "", 0},
		{"想放網頁語法進來的", evil, "不完整", "", "", 0},
	} {
		got := Read(x.stored)
		english(t, got.Problem)
		if !strings.Contains(lang.ZH.Err(got.Problem), x.problem) {
			t.Errorf("%s：原因應該有「%s」，得到 %q", x.name, x.problem, got.Problem)
		}
		if got.Comment != x.comment || got.Fingerprint != x.fingerprint || got.Bits != x.bits || got.Stored != x.stored {
			t.Errorf("%s：得到 %+v", x.name, got)
		}
	}
}

// 他可以自己取名字，不然清單上會有兩把都叫 me@MacBook。
func TestNamed(t *testing.T) {
	k, err := Parse(ed)
	if err != nil {
		t.Fatal(err)
	}
	for _, x := range []struct{ name, stored, want string }{
		{"", ed, ""},
		{" \t ", ed, ""},
		{" work   laptop ", bare(ed) + " work laptop", ""},
		{strings.Repeat("c", 201), "", "名稱最多 200 個字元"},
		{"家裡的筆電", "", "名稱只能有英文、數字和一般符號，例如 work-laptop"},
		{"-----BEGIN OPENSSH PRIVATE KEY-----", "", ErrPrivateKey.Error()},
	} {
		got, err := k.Named(x.name)
		if x.want != "" {
			if err == nil || err.Error() != x.want || got != (Key{}) {
				t.Errorf("%q：得到 %+v，%v", x.name, got, err)
			}
			continue
		}
		if err != nil || got.Stored != x.stored || !got.Same(k) {
			t.Errorf("%q：存成 %q，%v", x.name, got.Stored, err)
		}
	}
	none, _ := Parse(bare(ed))
	if got, err := none.Named("home"); err != nil || got.Stored != bare(ed)+" home" {
		t.Errorf("本來沒有註解的，存成 %q，%v", got.Stored, err)
	}
}

// 貼到私鑰的時候，要說得出是清單裡的哪一把。
func TestPublicOf(t *testing.T) {
	_, key, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	public, err := ssh.NewPublicKey(key.Public())
	if err != nil {
		t.Fatal(err)
	}
	want := Read(string(ssh.MarshalAuthorizedKey(public)))
	open, err := ssh.MarshalPrivateKey(key, "me@laptop")
	if err != nil {
		t.Fatal(err)
	}
	locked, err := ssh.MarshalPrivateKeyWithPassphrase(key, "me@laptop", []byte("x"))
	if err != nil {
		t.Fatal(err)
	}
	for name, input := range map[string]string{
		"沒設密碼": string(pem.EncodeToMemory(open)),
		"有設密碼": "\r\n" + strings.TrimSpace(string(pem.EncodeToMemory(locked))),
	} {
		if got, ok := PublicOf(input); !ok || !got.Same(want) {
			t.Errorf("%s：得到 %+v %v", name, got, ok)
		}
	}
	for _, input := range []string{"", "hello", ed, "-----BEGIN OPENSSH PRIVATE KEY-----\nAAAA\n-----END OPENSSH PRIVATE KEY-----"} {
		if got, ok := PublicOf(input); ok {
			t.Errorf("這裡面沒有，得到 %+v", got)
		}
	}
}

// 看得到自己貼了什麼，才知道要改哪裡。但是可能是私鑰的不行。
func TestCanShow(t *testing.T) {
	for input, want := range map[string]bool{
		"":                                 true,
		"~/.ssh/id_ed25519.pub":            true,
		rsa2048:                            true,
		ed + "\n" + ed2:                    true,
		strings.Repeat("Zm9vYmFy", 8):      false,
		"x\n" + strings.Repeat("Zm9v", 18): false,
	} {
		if CanShow(input) != want {
			t.Errorf("%.30q 應該是 %v", input, want)
		}
	}
}

const evil = `ssh-rsa AAAA </textarea><script>alert(1)</script>"><img src=x onerror=alert(2)>`

func TestID(t *testing.T) {
	for stored, want := range map[string]string{ // 用 shasum -a 256 算的
		ed:   "722bde4e84a67d01b28b1ce6dfc22eb33e95cd107b35a41a58885c414406266b",
		evil: "49974a399f90d7469d34e12f97a8752d27c6514d210bb60fb2dc5333ea3c0816",
	} {
		if got := Read(stored).ID(); got != want {
			t.Errorf("ID = %s，應該是 %s", got, want)
		}
	}
	if Read(ed).ID() == Read(ed+"\n").ID() {
		t.Error("ID 認的是 LDAP 裡的那一個值，差一個換行也是不同的值")
	}
}

func TestSame(t *testing.T) {
	added, err := Parse(ed)
	if err != nil {
		t.Fatal(err)
	}
	for name, stored := range map[string]string{
		"註解不一樣":    bare(ed) + " other-comment",
		"沒有註解":     bare(ed),
		"前面有選項":    `command="/bin/sh" ` + ed,
		"註解是中文":    bare(ed) + " 小明的筆電",
		"用 Tab 隔開": strings.ReplaceAll(ed, " ", "\t"),
	} {
		if s := Read(stored); !added.Same(s) || !s.Same(added) {
			t.Errorf("%s，但是同一把", name)
		}
	}
	for name, stored := range map[string]string{
		"別把": ed2,
		"內容一樣、但是要插實體金鑰的那種": skEd,
		"看不懂的": "ssh-ed25519 AAAA1 laptop",
	} {
		if added.Same(Read(stored)) {
			t.Errorf("%s不是同一把", name)
		}
	}
	n := "\x00" + strings.Repeat("\xff", 384)
	if !Read(build("ssh-rsa", e65537, n)).Same(Read(build("ssh-rsa", e65537, "\x00"+n))) {
		t.Error("RSA 的數字前面多補 0 還是同一把")
	}
	if a, b := Read("hello"), Read("world"); a.Same(b) || a.Same(a) {
		t.Error("看不懂的沒辦法比，不能都算同一把")
	}
}

// 不管貼什麼進來，收下的一定是一行、沒有選項、而且再看一次還是同一把。
func FuzzParse(f *testing.F) {
	for _, s := range []string{"", "hello", ed, rsa3072, ec256, skEc, edCert, evil, ed + "\n" + ed2, ed[:40] + "\n" + ed[40:], `command="x" ` + ed, bare(ed) + " 註解", "\xff\n\x00"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		if r := Read(s); r.Stored != s {
			t.Error("Read 不能改 Stored")
		}
		k, err := Parse(s)
		if err != nil {
			return
		}
		if strings.ContainsFunc(k.Stored, func(r rune) bool { return r < ' ' || r > '~' }) || !strings.HasPrefix(k.Stored, k.Type+" AAAA") {
			t.Errorf("存進去的不是單純的一行：%q", k.Stored)
		}
		if again, err := Parse(k.Stored); err != nil || again != k {
			t.Errorf("存進去的再看一次不一樣：%+v，%v", again, err)
		}
		if r := Read(k.Stored); r != k {
			t.Errorf("從 LDAP 讀回來不一樣：%+v", r)
		}
	})
}
