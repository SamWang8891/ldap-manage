package words

import (
	"slices"
	"testing"
)

func TestPieces(t *testing.T) {
	for _, x := range []struct {
		in    string
		plain string
		want  []Piece
	}{
		{"", "", nil},
		{"照著做就好", "照著做就好", []Piece{{"照著做就好", false}}},
		{"執行 `git pull`，再試一次", "執行 git pull，再試一次", []Piece{{"執行 ", false}, {"git pull", true}, {"，再試一次", false}}},
		{"`a``b`", "ab", []Piece{{"a", true}, {"b", true}}},
		{"少了一個 `git pull", "少了一個 git pull", []Piece{{"少了一個 `git pull", false}}},
	} {
		if got := Pieces(x.in); !slices.Equal(got, x.want) {
			t.Errorf("%q 切成 %+v，應該是 %+v", x.in, got, x.want)
		}
		if got := Plain(x.in); got != x.plain {
			t.Errorf("%q 拿掉反引號是 %q，應該是 %q", x.in, got, x.plain)
		}
	}
}
