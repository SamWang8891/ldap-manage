package labtest

import (
	"bytes"
	"io"
	"net"
	"net/url"
	"sync/atomic"
	"testing"

	ber "github.com/go-asn1-ber/asn1-ber"
)

// Proxy 放在程式和 slapd 中間，可以在指定的請求把線切斷，測「做到一半斷線」。
type Proxy struct {
	URL string

	count atomic.Int64 // 收到幾個請求了
	cut   atomic.Int64 // 第幾個請求要斷，0 是不斷
	lost  atomic.Bool  // true 是請求送到了，但是回應沒有回來
	write atomic.Int64 // 第一個寫入是第幾個請求，0 是還沒有

	before atomic.Pointer[func(raw []byte)]
}

// Before 設定每個請求送出去之前先做什麼，測「剛好在這兩個請求中間，別人改了東西」。raw 是請求的原樣。
func (p *Proxy) Before(do func(raw []byte)) { p.before.Store(&do) }

// NewProxy 開一個代理，target 是 slapd 的網址。測試結束會自己關掉。
func NewProxy(t testing.TB, target string) *Proxy {
	t.Helper()
	u, err := url.Parse(target)
	if err != nil {
		t.Fatal(err)
	}
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	p := &Proxy{URL: "ldap://" + l.Addr().String()}
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go p.serve(c, u.Host)
		}
	}()
	return p
}

// CutAt 設定從現在開始的第 n 個請求要斷線。answered 是 true 的話 server 有做，只是回應不見了。
func (p *Proxy) CutAt(n int, answered bool) {
	p.count.Store(0)
	p.write.Store(0)
	p.lost.Store(answered)
	p.cut.Store(int64(n))
}

// Count 是從上次 CutAt 之後經過了幾個請求。
func (p *Proxy) Count() int { return int(p.count.Load()) }

// FirstWrite 是從上次 CutAt 之後，第幾個請求開始有寫入。
func (p *Proxy) FirstWrite() int { return int(p.write.Load()) }

func (p *Proxy) serve(client net.Conn, target string) {
	defer client.Close()
	server, err := net.Dial("tcp", target)
	if err != nil {
		return
	}
	defer server.Close()
	var mute atomic.Bool
	go func() {
		defer client.Close()
		for {
			var raw bytes.Buffer
			if _, err := ber.ReadPacket(io.TeeReader(server, &raw)); err != nil {
				return
			}
			if mute.Load() { // 等到 server 真的做完、回答了，才斷線
				return
			}
			if _, err := client.Write(raw.Bytes()); err != nil {
				return
			}
		}
	}()
	for {
		var raw bytes.Buffer
		msg, err := ber.ReadPacket(io.TeeReader(client, &raw))
		if err != nil {
			return
		}
		n := p.count.Add(1)
		if len(msg.Children) > 1 && isWrite(msg.Children[1].Tag) {
			p.write.CompareAndSwap(0, n)
		}
		if n == p.cut.Load() {
			if !p.lost.Load() {
				return
			}
			mute.Store(true)
		}
		if do := p.before.Load(); do != nil {
			(*do)(raw.Bytes())
		}
		if _, err := server.Write(raw.Bytes()); err != nil {
			return
		}
	}
}

// isWrite 認得 modify、add、delete、modifyDN 和改密碼用的 extended。
func isWrite(tag ber.Tag) bool {
	switch tag {
	case 6, 8, 10, 12, 23:
		return true
	}
	return false
}
