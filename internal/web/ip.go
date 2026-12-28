package web

import (
	"net/http"
	"net/netip"
	"slices"
	"strings"
)

// ClientIP 是這個請求從哪個 IP 來的，看不出來就回傳空的 (IsValid 是 false)。
// X-Forwarded-For 誰都可以自己寫，所以只相信 proxies 加上去的：從右邊往左，第一個不是 proxies 的就是。
func ClientIP(r *http.Request, proxies []netip.Prefix) netip.Addr {
	from, err := netip.ParseAddrPort(r.RemoteAddr)
	if err != nil {
		return netip.Addr{}
	}
	ip := plain(from.Addr())
	hops := strings.Split(strings.Join(r.Header.Values("X-Forwarded-For"), ","), ",")
	for _, hop := range slices.Backward(hops) {
		if !slices.ContainsFunc(proxies, func(p netip.Prefix) bool { return p.Contains(ip) }) {
			break
		}
		next, err := netip.ParseAddr(strings.TrimSpace(hop))
		if err != nil {
			break // 看不懂的左邊是誰寫的就不知道了，停在最後一個確定的
		}
		ip = plain(next)
	}
	return ip
}

// plain 把 ::ffff:10.0.0.1 換回 10.0.0.1，再拿掉 %eth0 這種後綴，不然和網段比對會對不上。
func plain(ip netip.Addr) netip.Addr { return ip.Unmap().WithZone("") }
