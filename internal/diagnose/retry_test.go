package diagnose

import (
	"testing"
	"time"

	"ldapdesk/internal/loginlog"
)

// 15 分鐘內失敗 5 次才會鎖，剛好 15 分鐘的還算。
func TestRelocking(t *testing.T) {
	from5h := func(app string, d time.Duration) func(w *world) {
		return func(w *world) { w.retry(app, ago(5*time.Hour), d) }
	}
	for _, x := range []struct {
		name string
		want bool
		set  []func(w *world)
	}{
		{"每 30 秒", true, []func(w *world){from5h("gitlab", 30*time.Second)}},
		{"5 次剛好 15 分鐘", true, []func(w *world){from5h("gitlab", 225*time.Second)}},
		{"5 次超過 15 分鐘", false, []func(w *world){from5h("gitlab", 226*time.Second)}},
		{"每 4 分鐘", false, []func(w *world){from5h("gitlab", 4*time.Minute)}},
		{"兩個都是每 6 分鐘", true, []func(w *world){from5h("gitlab", 6*time.Minute), from5h("vpn", 6*time.Minute+time.Second)}},
		{"兩個都是每 8 分鐘", false, []func(w *world){from5h("gitlab", 8*time.Minute), from5h("vpn", 8*time.Minute+time.Second)}},
		{"慢的試了一整天，剛剛多了一個快的", true, []func(w *world){
			func(w *world) { w.retry("gitlab", ago(20*time.Hour), 10*time.Minute) },
			func(w *world) { w.retry("vpn", ago(20*time.Minute), 3*time.Minute) },
		}},
		{"慢的試了一整天，剛剛又多了一個慢的", true, []func(w *world){
			func(w *world) { w.retry("gitlab", ago(20*time.Hour), 6*time.Minute) },
			func(w *world) { w.retry("vpn", ago(40*time.Minute), 6*time.Minute) },
		}},
		{"每 6 分鐘，本人剛好也打錯三次", false, []func(w *world){from5h("gitlab", 6*time.Minute), func(w *world) {
			for i := range 3 {
				w.saw(loginlog.Denied, "gitlab", ago(10*time.Minute+time.Duration(i)*15*time.Second))
			}
		}}},
		{"每 6 分鐘，電腦睡了一晚，剛剛才又開始", false, []func(w *world){func(w *world) {
			w.retry("gitlab", ago(20*time.Hour), 6*time.Minute)
			w.asleep(ago(15*time.Hour), ago(8*time.Minute))
		}}},
		{"要錯 10 次才會鎖，現在才錯 7 次", true, []func(w *world){func(w *world) {
			w.Cfg.Lockout.MaxFailure = 10
			w.retry("gitlab", ago(6*time.Minute), time.Minute)
		}}},
		{"沒有程式", false, nil},
	} {
		w := newWorld(t)
		for _, set := range x.set {
			set(w)
		}
		c := newCheckup(w.Input, w.p)
		if got := len(c.retries()) > 0; got != (x.set != nil) {
			t.Errorf("%s：有沒有程式在重試得到 %v", x.name, got)
		}
		if got := len(c.relocking()) > 0; got != x.want {
			t.Errorf("%s：會不會再鎖得到 %v，應該是 %v", x.name, got, x.want)
		}
	}
}
