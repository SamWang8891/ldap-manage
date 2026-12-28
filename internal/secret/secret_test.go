package secret

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"log/slog"
	"strings"
	"testing"
)

func TestNeverPrinted(t *testing.T) {
	const plain = "Kq7vX2mLw4P-secret"
	s := New(plain)
	type holder struct {
		Name string
		Pass String
		Ptr  *String
		// 私有欄位 fmt 不能呼叫方法，會直接看裡面有什麼
		hidden String
		deep   struct{ list []String }
		byName map[string]String
	}
	h := holder{"x", s, &s, s, struct{ list []String }{[]String{s}}, map[string]String{"a": s}}

	var out bytes.Buffer
	for _, verb := range []string{"%v", "%+v", "%#v", "%s", "%q", "%x", "%X", "%d", "%10s", "%T"} {
		fmt.Fprintf(&out, verb+"\n", s)
		fmt.Fprintf(&out, verb+"\n", h)
		fmt.Fprintf(&out, verb+"\n", &h)
		fmt.Fprintf(&out, verb+"\n", []String{s})
		fmt.Fprintf(&out, verb+"\n", map[string]String{"a": s})
	}
	fmt.Fprintln(&out, s, h, errors.New(fmt.Sprint(s)))
	j, err := json.Marshal(h)
	if err != nil {
		t.Fatal(err)
	}
	out.Write(j)
	slog.New(slog.NewTextHandler(&out, nil)).Info("m", "p", s, "h", h)
	slog.New(slog.NewJSONHandler(&out, nil)).Info("m", "p", s, "h", h)
	if err := template.Must(template.New("").Parse(`{{.Pass}} {{.}} <a href="{{.Pass}}">`)).Execute(&out, h); err != nil {
		t.Fatal(err)
	}

	hex := fmt.Sprintf("%x", plain)
	for _, bad := range []string{plain, hex, strings.ToUpper(hex)} {
		if strings.Contains(out.String(), bad) {
			t.Errorf("印出來了：%s", out.String())
		}
	}
	if s.Reveal() != plain {
		t.Error("Reveal 應該回傳原本的內容")
	}
}
