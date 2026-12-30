package loginlog

import (
	"strings"
	"testing"
)

// 每條規則一個。want 是全部的紀錄，照時間排。
func TestRules(t *testing.T) {
	c := load(t)
	for _, x := range []struct{ name, log, want string }{
		{"ACCEPT 比登入的結果還晚", join(
			bind(0, 1, 0, "uid=ming.wang,{E}", 49), accept(.031, 1, "10.0.0.5"), closed(1, 1),
		), "0.03 ming.wang denied ip=10.0.0.5"},

		{"連線關掉之後才寫 ACCEPT，不會影響下一條同樣編號的連線", join(
			bind(0, 1, 0, "uid=ming.wang,{E}", 49), closed(.032, 1), accept(.033, 1, "10.0.0.5"),
			bind(9, 1, 0, "uid=jh.lin,{E}", 49), accept(9.04, 1, "10.0.0.6"),
		), "0.03 ming.wang denied ip=10.0.0.5\n9.03 jh.lin denied ip=10.0.0.6"},

		{"IP 晚到，再配一次是哪個服務", join(
			service(0, 1, "10.0.0.5", "gitlab"), search(1, 1, 1, member("gitlab", "ming.wang"), 1),
			bind(1.01, 2, 0, "uid=ming.wang,{E}", 0), accept(1.05, 2, "10.0.0.5"),
		), "1.04 ming.wang ok app=gitlab ip=10.0.0.5"},

		{"服務帳號寫成 uid=，或放在更下面一層，也是服務帳號", join(
			bind(0, 1, 0, "uid=gitlab,{S}", 0), bind(1, 1, 1, "uid=ming.wang,{E}", 0), bind(2, 2, 0, "cn=gitlab,ou=more,{S}", 0), bind(3, 2, 1, "uid=jh.lin,{E}", 0),
		), "1.03 ming.wang ok app=gitlab\n3.03 jh.lin ok app=gitlab"},

		{"服務自己的 IP 晚到，也配得到", join(
			bind(0, 1, 0, "cn=gitlab,{S}", 0), search(.04, 1, 1, member("gitlab", "ming.wang"), 1), accept(.05, 1, "10.0.0.5"),
			login(.06, 2, "10.0.0.5", "ming.wang", 0), search(1, 1, 2, member("gitlab", "jh.lin"), 0),
		), "0.09 ming.wang ok app=gitlab ip=10.0.0.5\n1.001 jh.lin not_found app=gitlab ip=10.0.0.5"},

		{"IP 晚到，已經知道是哪個服務的不會變", join(
			bind(0, 1, 0, "cn=gitlab,{S}", 0), bind(.04, 1, 1, "uid=ming.wang,{E}", 0), accept(.08, 1, "10.0.0.5"),
		), "0.07 ming.wang ok app=gitlab ip=10.0.0.5"},

		{"IP 還不知道的時候換人登入，要改密碼的是後面那個", join(
			bind(0, 1, 0, "uid=ming.wang,{E}", 0), bind(.04, 1, 1, "uid=jh.lin,{E}", 0), restricted(.08, 1, 2), accept(.09, 1, "10.0.0.5"),
		), "0.03 ming.wang ok ip=10.0.0.5\n0.07 jh.lin must_change ip=10.0.0.5"},

		{"兩邊都不知道 IP 的不能配", join(
			bind(0, 1, 5, "cn=gitlab,{S}", 0), search(1, 1, 6, member("gitlab", "ming.wang"), 1), bind(1.1, 2, 0, "uid=ming.wang,{E}", 0),
		), "1.13 ming.wang ok"},

		{"服務的 IP 晚到，已經記下來的 not_found 也要補", join(
			bind(0, 1, 0, "cn=gitlab,{S}", 0), search(.04, 1, 1, member("gitlab", "jh.lin"), 0), accept(.05, 1, "10.0.0.5"),
		), "0.041 jh.lin not_found app=gitlab ip=10.0.0.5"},

		{"整批同步拿掉之後 IP 才到，不能又跑出來", join(
			bind(0, 1, 0, "cn=openproject,{S}", 0), search(.04, 1, 1, member("openproject", "a1"), 0), search(.05, 1, 2, member("openproject", "a2"), 0),
			search(.06, 1, 3, member("openproject", "a3"), 0), search(.07, 1, 4, member("openproject", "a4"), 0), search(.08, 1, 5, member("openproject", "a5"), 0),
			accept(.09, 1, "10.0.0.5"),
		), ""},

		{"從 ldapi 進來的", join(
			"0 conn=1 fd=14 ACCEPT from PATH=/run/slapd/ldapi (PATH=/run/slapd/ldapi)", bind(0, 1, 0, "uid=ming.wang,{E}", 0),
		), "0.03 ming.wang ok ip=local"},

		{"IPv6", join(
			"0 conn=1 fd=14 ACCEPT from IP=[2001:DB8::7]:50320 (IP=[::]:636)", bind(0, 1, 0, "uid=ming.wang,{E}", 0),
			"1 conn=2 fd=15 ACCEPT from IP=[::ffff:10.0.0.5]:50320 (IP=[::]:636)", bind(1, 2, 0, "uid=ming.wang,{E}", 0),
			"2 conn=3 fd=16 ACCEPT from IP=[fe80::1%<b>]:50320 (IP=[::]:636)", bind(2, 3, 0, "uid=ming.wang,{E}", 0),
		), "0.03 ming.wang ok ip=2001:db8::7\n1.03 ming.wang ok ip=10.0.0.5\n2.03 ming.wang ok ip=fe80::1"},

		{"IP 的格式不對就當作不知道", join(
			`0 conn=1 fd=14 ACCEPT from IP=<b>1.2.3.4</b>:1 (IP=0.0.0.0:636)`, bind(0, 1, 0, "uid=ming.wang,{E}", 0),
		), "0.03 ming.wang ok"},

		{"重開之後編號重用，看到 ACCEPT", join(
			service(0, 1000, "10.0.0.5", "mantis"), login(5, 1000, "10.0.0.6", "ming.wang", 49),
		), "5.03 ming.wang denied ip=10.0.0.6"},

		{"重開之後編號重用，還沒看到 ACCEPT 就從 op=0 開始", join(
			service(0, 1000, "10.0.0.5", "mantis"), bind(60, 1000, 0, "uid=ming.wang,{E}", 49), accept(60.04, 1000, "10.0.0.6"),
		), "60.03 ming.wang denied ip=10.0.0.6"},

		{"log 從連線中間開始，重開之後編號重用，ACCEPT 又晚到", join(
			bind(0, 1000, 7, "cn=mantis,{S}", 0), bind(60, 1000, 0, "uid=ming.wang,{E}", 49), accept(60.04, 1000, "10.0.0.6"),
		), "60.03 ming.wang denied ip=10.0.0.6"},

		{"還沒有結果就重開了，之後編號重用，之前那次也要記", join(
			accept(0, 1000, "10.0.0.5"), `0 conn=1000 op=0 BIND dn="uid=jh.lin,{E}" method=128`,
			bind(60, 1000, 0, "uid=ming.wang,{E}", 49), accept(60.04, 1000, "10.0.0.6"),
		), "0 jh.lin no_answer ip=10.0.0.5\n60.03 ming.wang denied ip=10.0.0.6"},

		{"只看到關掉的那一行，之後編號重用", join(
			closed(0, 7), bind(10, 7, 0, "cn=gitlab,{S}", 0), accept(10.04, 7, "10.0.0.5"), search(11, 7, 1, member("gitlab", "jh.lin"), 0),
		), "11.001 jh.lin not_found app=gitlab ip=10.0.0.5"},

		{"重開之後編號重用，第一件事是 StartTLS", join(
			service(0, 1000, "10.0.0.5", "mantis"), `
			60 conn=1000 op=0 EXT oid=1.3.6.1.4.1.1466.20037
			60 conn=1000 op=0 STARTTLS
			60.001 conn=1000 op=0 RESULT oid= err=0 qtime=0.000018 etime=0.000080 text=`,
			bind(60.01, 1000, 1, "uid=ming.wang,{E}", 49), accept(60.05, 1000, "10.0.0.6"),
		), "60.04 ming.wang denied ip=10.0.0.6"},

		{"很久以前開的連線沒看過 ACCEPT，之後的 ACCEPT 是新的一條", join(
			bind(0, 1000, 7, "cn=mantis,{S}", 0), login(60, 1000, "10.0.0.6", "ming.wang", 49),
		), "60.03 ming.wang denied ip=10.0.0.6"},

		{"塞一行假的 slapd starting，還開著的連線不受影響", join(
			service(0, 1, "10.0.0.5", "gitlab"), accept(1, 2, "10.0.0.7"), `1 conn=2 op=0 BIND dn="uid=ming.wang,{E}" method=128`,
			"1.01 slapd starting",
			"1.03 conn=2 op=0 RESULT tag=97 err=49 qtime=0.000024 etime=0.030072 text=",
			search(2, 1, 1, member("gitlab", "jh.lin"), 0),
		), "1.01  restart\n1.03 ming.wang denied ip=10.0.0.7\n2.001 jh.lin not_found app=gitlab ip=10.0.0.5"},

		{"一分鐘內的 slapd starting 算同一次", "0 slapd starting\n10 slapd starting\n59 slapd starting\n61 slapd starting",
			"0  restart\n61  restart"},

		{"塞假的 ACCEPT 或 closed 也藏不住還沒有結果的登入", join(
			accept(0, 1, "10.0.0.5"), `0 conn=1 op=0 BIND dn="uid=ming.wang,{E}" method=128`, accept(.01, 1, "10.9.9.9"),
			accept(1, 2, "10.0.0.5"), `1 conn=2 op=0 BIND dn="uid=jh.lin,{E}" method=128`, closed(1.01, 2),
		), "0 ming.wang no_answer ip=10.0.0.5\n1.01 jh.lin no_answer ip=10.0.0.5"},

		// 前兩行是真的 slapd 收到帶換行的 DN 時寫的樣子
		{"DN 裡塞換行，假的紀錄格式不對就不收", `
			0 conn=1 op=0 do_bind: invalid dn (uid=x
			0.1 conn=7 fd=1 ACCEPT from IP=<script>:1 (IP=0.0.0.0:636)
			0.2 conn=7 op=0 BIND dn="uid=<b>ceo</b>,{E}" method=128
			0.3 conn=7 op=0 RESULT tag=97 err=49 qtime=0.000001 etime=0.000001 text=
			0.4 conn=7 op=1 BIND dn="uid=ming.wang,ou=a` + "\x1b[31m" + `b,{B}" method=128
			0.5 conn=7 op=1 RESULT tag=97 err=49 qtime=0.000001 etime=0.000001 text=
			0.6 conn=99999999999999999999999 op=0 BIND dn="uid=ming.wang,{E}" method=128
			0.7 conn=99999999999999999999999 op=0 RESULT tag=97 err=49 qtime=0.000001 etime=0.000001 text=
			)
			0.8 conn=1 op=0 RESULT tag=97 err=34 qtime=0.000003 etime=0.000046 text=invalid DN
			0.9 conn=1 op=1 BIND dn="uid=a
			b,{E}" method=128
			1 conn=1 op=1 RESULT tag=97 err=49 qtime=0.000003 etime=0.001025 text=
		`, ""},

		{"沒等結果就斷線：密碼對的是 ok，不對的是 no_answer", `
			0 conn=1 fd=14 ACCEPT from IP=10.0.0.5:49974 (IP=0.0.0.0:636)
			0 conn=1 op=0 BIND dn="uid=ming.wang,{E}" method=128
			0.028 conn=1 fd=14 closed (connection lost)
			1 conn=2 fd=14 ACCEPT from IP=10.0.0.5:49992 (IP=0.0.0.0:636)
			1 conn=2 op=0 BIND dn="uid=ming.wang,{E}" method=128
			1 conn=2 op=1 UNBIND
			1.009 conn=2 op=0 BIND dn="uid=ming.wang,{E}" mech=SIMPLE bind_ssf=0 ssf=0
			1.016 conn=2 fd=14 closed
		`, "0.028 ming.wang no_answer ip=10.0.0.5\n1.016 ming.wang ok ip=10.0.0.5"},

		{"沒等結果就斷線的，推算鎖定時算一次失敗", join(
			login(0, 1, "10.0.0.5", "ming.wang", 49), login(1, 2, "10.0.0.5", "ming.wang", 49),
			login(2, 3, "10.0.0.5", "ming.wang", 49), login(3, 4, "10.0.0.5", "ming.wang", 49),
			accept(4, 5, "10.0.0.5"), `4 conn=5 op=0 BIND dn="uid=ming.wang,{E}" method=128`, closed(4.1, 5),
			login(5, 6, "10.0.0.5", "ming.wang", 49),
		), `0.03 ming.wang denied ip=10.0.0.5
			1.03 ming.wang denied ip=10.0.0.5
			2.03 ming.wang denied ip=10.0.0.5
			3.03 ming.wang denied ip=10.0.0.5
			4.1 ming.wang no_answer ip=10.0.0.5 locks
			5.03 ming.wang locked ip=10.0.0.5`},

		{"登入成功但是要先改密碼，不管他接著做什麼", join(
			login(0, 1, "10.0.0.5", "jh.lin", 0), `
			0.1 conn=1 op=1 CMP dn="uid=jh.lin,{E}" attr="mail"
			0.1 conn=1 op=1 RESULT tag=111 err=50 qtime=0.000006 etime=0.000066 text=Operations are restricted to bind/unbind/abandon/StartTLS/modify password`,
		), "0.03 jh.lin must_change ip=10.0.0.5"},

		{"權限不夠也是 50，但不是要改密碼", join(
			login(0, 1, "10.0.0.5", "jh.lin", 0), `
			0.1 conn=1 op=1 MOD dn="uid=admin.wang,{E}"
			0.1 conn=1 op=1 MOD attr=mail
			0.1 conn=1 op=1 RESULT tag=103 err=50 qtime=0.000006 etime=0.003932 text=`,
		), "0.03 jh.lin ok ip=10.0.0.5"},

		{"空密碼不算打錯，也不會鎖", join(
			login(0, 1, "10.0.0.5", "ming.wang", 53), login(1, 2, "10.0.0.5", "ming.wang", 53), login(2, 3, "10.0.0.5", "ming.wang", 53),
			login(3, 4, "10.0.0.5", "ming.wang", 53), login(4, 5, "10.0.0.5", "ming.wang", 53), login(5, 6, "10.0.0.5", "ming.wang", 49),
		), `0.03 ming.wang refused ip=10.0.0.5
			1.03 ming.wang refused ip=10.0.0.5
			2.03 ming.wang refused ip=10.0.0.5
			3.03 ming.wang refused ip=10.0.0.5
			4.03 ming.wang refused ip=10.0.0.5
			5.03 ming.wang denied ip=10.0.0.5`},

		{"本人鎖定自己的帳號，別人停用他的不算", join(
			login(0, 1, "10.0.0.5", "jh.lin", 0), `
			1 conn=1 op=1 MOD dn="uid=jh.lin,{E}"
			1 conn=1 op=1 MOD attr=sambaAcctFlags sambaAcctFlags description pwdEndTime
			1 conn=1 op=1 RESULT tag=103 err=0 qtime=0.000006 etime=0.003932 text=
			2 conn=1 op=2 MOD dn="uid=ming.wang,{E}"
			2 conn=1 op=2 MOD attr=pwdEndTime sambaAcctFlags description
			2 conn=1 op=2 RESULT tag=103 err=0 qtime=0.000006 etime=0.003932 text=`,
		), `0.03 jh.lin ok ip=10.0.0.5
			1 jh.lin self_locked ip=10.0.0.5 by=self`},

		{"直接改 userPassword 也是改密碼，沒成功的不算", join(
			accept(0, 1, "10.0.0.5"), bind(0, 1, 0, "cn=admin,{B}", 0), `
			1 conn=1 op=1 MOD dn="uid=jh.lin,{E}"
			1 conn=1 op=1 MOD attr=displayName USERPASSWORD title
			1.1 conn=1 op=1 RESULT tag=103 err=0 qtime=0.000004 etime=0.014361 text=
			2 conn=1 op=2 MOD dn="uid=ming.wang,{E}"
			2 conn=1 op=2 MOD attr=userPassword
			2.1 conn=1 op=2 RESULT tag=103 err=19 qtime=0.000004 etime=0.014361 text=Password fails quality checking policy
			3 conn=1 op=3 MOD dn="uid=ming.wang,{E}"
			3 conn=1 op=3 MOD attr=userPasswordHint pwdReset
			3.1 conn=1 op=3 RESULT tag=103 err=0 qtime=0.000004 etime=0.014361 text=
			4 conn=1 op=4 MOD dn="cn=app-gitlab,{G}"
			4 conn=1 op=4 MOD attr=userPassword
			4.1 conn=1 op=4 RESULT tag=103 err=0 qtime=0.000004 etime=0.014361 text=`,
		), "0.03 cn=admin ok ip=10.0.0.5\n1.1 jh.lin password_changed ip=10.0.0.5 by=cn=admin"},

		{"改密碼順便解鎖的，記成改密碼", join(
			accept(0, 1, "10.0.0.5"), bind(0, 1, 0, "cn=admin,{B}", 0), `
			1 conn=1 op=1 MOD dn="uid=jh.lin,{E}"
			1 conn=1 op=1 MOD attr=userPassword pwdAccountLockedTime
			1.1 conn=1 op=1 RESULT tag=103 err=0 qtime=0.000004 etime=0.014361 text=
			2 conn=1 op=2 MOD dn="uid=ming.wang,{E}"
			2 conn=1 op=2 MOD attr=pwdAccountLockedTime userPassword
			2.1 conn=1 op=2 RESULT tag=103 err=0 qtime=0.000004 etime=0.014361 text=`,
		), `0.03 cn=admin ok ip=10.0.0.5
			1.1 jh.lin password_changed ip=10.0.0.5 by=cn=admin
			2.1 ming.wang password_changed ip=10.0.0.5 by=cn=admin`},

		{"別的組織同名的人改的，不是他自己改的", join(
			accept(0, 1, "10.0.0.5"), bind(0, 1, 0, "uid=ming.wang,ou=branch,{B}", 0), `
			1 conn=1 op=1 EXT oid=1.3.6.1.4.1.4203.1.11.1
			1 conn=1 op=1 PASSMOD id="uid=ming.wang,{E}" new
			1.1 conn=1 op=1 RESULT oid= err=0 qtime=0.000004 etime=0.025122 text=`,
		), "0.03 ming.wang ok ip=10.0.0.5\n1.1 ming.wang password_changed ip=10.0.0.5 by=ming.wang"},

		{"改密碼：沒寫是誰就是自己，舊密碼打錯的不算", join(
			accept(0, 1, "10.0.0.5"), bind(0, 1, 0, "cn=pwpage,{S}", 0), bind(1, 1, 1, "uid=jh.lin,{E}", 0), `
			2 conn=1 op=2 EXT oid=1.3.6.1.4.1.4203.1.11.1
			2 conn=1 op=2 PASSMOD id="uid=jh.lin,{E}" old new
			2.1 conn=1 op=2 RESULT oid= err=53 qtime=0.000005 etime=0.010545 text=unwilling to verify old password
			3 conn=1 op=3 EXT oid=1.3.6.1.4.1.4203.1.11.1
			3 conn=1 op=3 PASSMOD old new
			3.1 conn=1 op=3 RESULT oid= err=0 qtime=0.000004 etime=0.025122 text=`,
			bind(4, 1, 4, "cn=pwpage,{S}", 0), `
			5 conn=1 op=5 EXT oid=1.3.6.1.4.1.4203.1.11.1
			5 conn=1 op=5 PASSMOD id="UID=JH.Lin, OU=hq,dc=example, dc=org" new
			5.1 conn=1 op=5 RESULT oid= err=0 qtime=0.000004 etime=0.025122 text=`,
		), `1.03 jh.lin ok app=pwpage ip=10.0.0.5
			3.1 jh.lin password_changed app=pwpage ip=10.0.0.5 by=self
			5.1 jh.lin password_changed app=pwpage ip=10.0.0.5 by=cn=pwpage`},

		{"解鎖之後重新算", join(
			login(0, 1, "10.0.0.5", "ming.wang", 49), login(1, 2, "10.0.0.5", "ming.wang", 49), login(2, 3, "10.0.0.5", "ming.wang", 49),
			login(3, 4, "10.0.0.5", "ming.wang", 49), login(4, 5, "10.0.0.5", "ming.wang", 49),
			login(5, 6, "10.0.0.7", "desk.lee", 0), `
			6 conn=6 op=1 MOD dn="uid=ming.wang,{E}"
			6 conn=6 op=1 MOD attr=pwdaccountlockedtime
			6.1 conn=6 op=1 RESULT tag=103 err=0 qtime=0.000004 etime=0.005246 text=`,
			login(7, 7, "10.0.0.5", "ming.wang", 49),
		), `0.03 ming.wang denied ip=10.0.0.5
			1.03 ming.wang denied ip=10.0.0.5
			2.03 ming.wang denied ip=10.0.0.5
			3.03 ming.wang denied ip=10.0.0.5
			4.03 ming.wang denied ip=10.0.0.5 locks
			5.03 desk.lee ok ip=10.0.0.7
			6.1 ming.wang unlocked ip=10.0.0.7 by=desk.lee
			7.03 ming.wang denied ip=10.0.0.5`},

		{"cn=admin 只記成功和密碼錯，不會鎖", join(
			accept(0, 1, "10.0.0.5"), bind(0, 1, 0, "cn=admin,{B}", 49), bind(1, 1, 1, "cn=admin,{B}", 49), bind(2, 1, 2, "CN=Admin,{B}", 49),
			bind(3, 1, 3, "cn=admin,{B}", 49), bind(4, 1, 4, "cn=admin,{B}", 49), bind(5, 1, 5, "cn=admin,{B}", 49),
			bind(6, 1, 6, "cn=admin,{B}", 53), bind(7, 1, 7, "cn=admin,{B}", 0),
		), `0.03 cn=admin denied ip=10.0.0.5
			1.03 cn=admin denied ip=10.0.0.5
			2.03 cn=admin denied ip=10.0.0.5
			3.03 cn=admin denied ip=10.0.0.5
			4.03 cn=admin denied ip=10.0.0.5
			5.03 cn=admin denied ip=10.0.0.5
			7.03 cn=admin ok ip=10.0.0.5`},

		{"not_people 的帳號當作服務，只記失敗，也不會鎖", join(
			login(0, 1, "10.0.0.5", "unix-reader", 0),
			login(1, 2, "10.0.0.5", "unix-reader", 49), login(2, 3, "10.0.0.5", "unix-reader", 49), login(3, 4, "10.0.0.5", "unix-reader", 49),
			login(4, 5, "10.0.0.5", "unix-reader", 49), login(5, 6, "10.0.0.5", "unix-reader", 49), login(6, 7, "10.0.0.5", "unix-reader", 49),
			search(7, 1, 1, "(&(uid=ming.wang)(objectClass=posixAccount)(uid=*)(&(uidNumber=*)(!(uidNumber=0))))", 1),
			login(7.1, 8, "10.0.0.5", "ming.wang", 0),
		), `1.03 unix-reader service_denied app=unix-reader ip=10.0.0.5
			2.03 unix-reader service_denied app=unix-reader ip=10.0.0.5
			3.03 unix-reader service_denied app=unix-reader ip=10.0.0.5
			4.03 unix-reader service_denied app=unix-reader ip=10.0.0.5
			5.03 unix-reader service_denied app=unix-reader ip=10.0.0.5
			6.03 unix-reader service_denied app=unix-reader ip=10.0.0.5
			7.13 ming.wang ok app=unix-reader ip=10.0.0.5`},

		{"服務帳號登不進去", join(
			accept(0, 1, "10.0.0.5"), bind(0, 1, 0, "cn=harbor,{S}", 49), bind(1, 1, 1, "cn=VPN-Lookup,{S}", 13),
			bind(2, 1, 2, "cn=harbor,{S}", 50), bind(3, 1, 3, "cn=harbor,{S}", 53),
		), `0.03 cn=harbor service_denied app=harbor ip=10.0.0.5
			1.03 cn=vpn-lookup service_denied app=vpn ip=10.0.0.5
			2.03 cn=harbor service_denied app=harbor ip=10.0.0.5`},

		{"服務帳號登入成功，但是要先改密碼，等於不能用，每次登入記一筆", join(
			login(0, 1, "10.0.0.5", "ming.wang", 0), bind(1, 1, 1, "cn=old-app,{S}", 0), restricted(2, 1, 2), restricted(3, 1, 3),
			bind(4, 1, 4, "cn=old-app,{S}", 0), restricted(5, 1, 5),
		), `0.03 ming.wang ok ip=10.0.0.5
			2.001 cn=old-app service_denied app=old-app ip=10.0.0.5
			5.001 cn=old-app service_denied app=old-app ip=10.0.0.5`},

		{"我們自己的程式會先留記號", join(
			accept(0, 1, "10.0.0.5"), `
			0 conn=1 op=0 SRCH base="" scope=0 deref=0 filter="(cn=ldapdesk-portal)"
			0 conn=1 op=0 SEARCH RESULT tag=101 err=0 qtime=0.000001 etime=0.000031 nentries=0 text=`,
			bind(.1, 1, 1, "uid=ming.wang,{E}", 0), search(1, 1, 2, "(cn=ldapdesk-other)", 0), search(2, 1, 3, member("gitlab", "jh.lin"), 0),
			bind(3, 1, 4, "uid=ming.wang,{E}", 49),
		), "0.13 ming.wang ok app=ldapdesk-portal ip=10.0.0.5\n3.03 ming.wang denied app=ldapdesk-portal ip=10.0.0.5"},

		{"留了記號再用服務帳號登入，還是算我們自己的程式。別的查詢不是記號", join(
			accept(0, 1, "10.0.0.5"), search(0, 1, 0, "(cn=ldapdesk-portal)", 0), bind(.1, 1, 1, "cn=pwpage,{S}", 0), bind(1, 1, 2, "uid=ming.wang,{E}", 0),
			accept(2, 2, "10.0.0.6"), search(2, 2, 0, "(cn=printer)", 0), bind(2.1, 2, 1, "uid=ming.wang,{E}", 0),
			accept(3, 3, "10.0.0.7"), bind(3, 3, 0, "cn=admin,{B}", 0), search(4, 3, 1, "(cn=ldapdesk-portal)", 1), `
			5 conn=3 op=2 MOD dn="uid=jh.lin,{E}"
			5 conn=3 op=2 MOD attr=userPassword
			5.1 conn=3 op=2 RESULT tag=103 err=0 qtime=0.000004 etime=0.014361 text=`,
		), `1.03 ming.wang ok app=ldapdesk-portal ip=10.0.0.5
			2.13 ming.wang ok ip=10.0.0.6
			3.03 cn=admin ok ip=10.0.0.7
			5.1 jh.lin password_changed ip=10.0.0.7 by=cn=admin`},

		{"服務一次送出好幾個查詢，結果的順序不一樣也對得起來", join(
			service(0, 1, "10.0.0.5", "gitlab"), `
			1 conn=1 op=1 SRCH base="{B}" scope=2 deref=0 filter="`+member("gitlab", "a1")+`"
			1 conn=1 op=2 SRCH base="{B}" scope=2 deref=0 filter="`+member("gitlab", "a2")+`"
			1 conn=1 op=3 SRCH base="{B}" scope=2 deref=0 filter="`+member("gitlab", "a3")+`"
			1 conn=1 op=4 SRCH base="{B}" scope=2 deref=0 filter="`+member("gitlab", "a4")+`"
			1.1 conn=1 op=4 SEARCH RESULT tag=101 err=0 qtime=0.000021 etime=0.001442 nentries=0 text=
			1.2 conn=1 op=2 SEARCH RESULT tag=101 err=0 qtime=0.000021 etime=0.001442 nentries=0 text=
			1.3 conn=1 op=3 SEARCH RESULT tag=101 err=0 qtime=0.000021 etime=0.001442 nentries=1 text=
			1.4 conn=1 op=1 SEARCH RESULT tag=101 err=0 qtime=0.000021 etime=0.001442 nentries=0 text=`,
		), `1.1 a4 not_found app=gitlab ip=10.0.0.5
			1.2 a2 not_found app=gitlab ip=10.0.0.5
			1.4 a1 not_found app=gitlab ip=10.0.0.5`},

		{"一次查詢只配一次登入", join(
			service(0, 1, "10.0.0.5", "gitlab"), search(1, 1, 1, member("gitlab", "ming.wang"), 1),
			login(1.1, 2, "10.0.0.5", "ming.wang", 49), login(1.5, 3, "10.0.0.5", "ming.wang", 49),
		), "1.13 ming.wang denied app=gitlab ip=10.0.0.5\n1.53 ming.wang denied ip=10.0.0.5"},

		// 從這裡開始的九個，都是真的服務會做的事，看 testdata/real
		{"登入之後換成他自己的身分又查一次，那次不是服務查的，不能拿去配別條連線", join(
			service(0, 1, "10.0.0.5", "gitlab"), search(1, 1, 1, member("gitlab", "ming.wang"), 1), bind(1.1, 1, 2, "uid=ming.wang,{E}", 0),
			search(1.2, 1, 3, member("gitlab", "ming.wang"), 1), login(1.5, 2, "10.0.0.5", "ming.wang", 0),
		), "1.13 ming.wang ok app=gitlab ip=10.0.0.5\n1.53 ming.wang ok ip=10.0.0.5"},

		{"在自己的連線上讓人登入的服務，登入完又查他一次，也不能拿去配別條連線", join(
			service(0, 1, "10.0.0.5", "gitlab"), search(1, 1, 1, member("gitlab", "ming.wang"), 1), bind(1.1, 1, 2, "uid=ming.wang,{E}", 0),
			bind(1.2, 1, 3, "cn=gitlab,{S}", 0), search(1.3, 1, 4, member("gitlab", "ming.wang"), 1), login(1.5, 2, "10.0.0.5", "ming.wang", 0),
		), "1.13 ming.wang ok app=gitlab ip=10.0.0.5\n1.53 ming.wang ok ip=10.0.0.5"},

		{"要的欄位和登入的時候不一樣，是服務在查姓名和 email：找不到的不記，找到的排在後面才配", join(
			service(0, 1, "10.0.0.5", "openproject"), ask(1, 1, 1, member("openproject", "ming.wang"), "uid dn", 1), login(1.1, 2, "10.0.0.5", "ming.wang", 0),
			ask(2, 1, 2, member("openproject", "jh.lin"), "mail displayName", 0),
			ask(3, 1, 3, member("openproject", "ming.wang"), "uid dn", 1), ask(3.1, 1, 4, member("openproject", "ming.wang"), "mail displayName", 1),
			login(3.2, 3, "10.0.0.5", "ming.wang", 0), ask(3.3, 1, 5, member("openproject", "ming.wang"), "uid dn", 1), login(3.4, 4, "10.0.0.5", "ming.wang", 0),
			ask(5, 1, 6, member("openproject", "jh.lin"), "uid dn", 0),
		), `1.13 ming.wang ok app=openproject ip=10.0.0.5
			3.23 ming.wang ok app=openproject ip=10.0.0.5
			3.43 ming.wang ok app=openproject ip=10.0.0.5
			5.001 jh.lin not_found app=openproject ip=10.0.0.5`},

		{"服務更新之後要的欄位變了，有人登入一次就會認得新的", join(
			service(0, 1, "10.0.0.5", "openproject"), ask(1, 1, 1, member("openproject", "ming.wang"), "uid", 1), login(1.1, 2, "10.0.0.5", "ming.wang", 0),
			ask(50, 1, 2, member("openproject", "jh.lin"), "uid mail", 0),
			ask(100, 1, 3, member("openproject", "ming.wang"), "uid mail", 1), login(100.2, 4, "10.0.0.5", "ming.wang", 0),
			ask(200, 1, 4, member("openproject", "jh.lin"), "uid mail", 0),
		), `1.13 ming.wang ok app=openproject ip=10.0.0.5
			100.23 ming.wang ok app=openproject ip=10.0.0.5
			200.001 jh.lin not_found app=openproject ip=10.0.0.5`},

		{"整批同步的時候查一個人就換一條連線：前後找到了別人，卻沒有人登入", join(
			service(0, 1, "10.0.0.5", "openproject"), search(.1, 1, 1, member("openproject", "ming.wang"), 1), login(.2, 2, "10.0.0.5", "ming.wang", 0),
			service(10, 3, "10.0.0.5", "openproject"), search(10.1, 3, 1, member("openproject", "a1"), 1),
			service(10.2, 4, "10.0.0.5", "openproject"), search(10.3, 4, 1, member("openproject", "jh.lin"), 0),
			// 兩個人剛好一起登入，一個有權限一個沒有，就不是同步。有的服務會多查一次，也一樣
			service(20, 5, "10.0.0.5", "openproject"), search(20.1, 5, 1, member("openproject", "a1"), 1),
			service(20.2, 6, "10.0.0.5", "openproject"), search(20.3, 6, 1, member("openproject", "jh.lin"), 0), login(20.4, 7, "10.0.0.5", "a1", 0),
			service(20.5, 8, "10.0.0.5", "openproject"), search(20.6, 8, 1, member("openproject", "a1"), 1),
		), `0.23 ming.wang ok app=openproject ip=10.0.0.5
			20.301 jh.lin not_found app=openproject ip=10.0.0.5
			20.43 a1 ok app=openproject ip=10.0.0.5`},

		{"一次登入查了三遍都找不到，只算一次", join(
			service(0, 1, "10.0.0.5", "wikijs"), search(1, 1, 1, member("wikijs", "jh.lin"), 0), search(1.002, 1, 2, member("wikijs", "jh.lin"), 0), search(3, 1, 3, member("wikijs", "jh.lin"), 0),
		), "1.001 jh.lin not_found app=wikijs ip=10.0.0.5\n3.001 jh.lin not_found app=wikijs ip=10.0.0.5"},

		{"保留的名稱不會是人，查不到不用記", join(
			service(0, 1, "10.0.0.5", "mantis"), search(1, 1, 1, member("mantis", "administrator"), 0), search(2, 1, 2, member("mantis", "jh.lin"), 0),
		), "2.001 jh.lin not_found app=mantis ip=10.0.0.5"},

		{"沒看過它讓人登入的服務，查到了沒有人登入也不能當作整批同步", join(
			service(0, 1, "10.0.0.5", "nas"), search(.1, 1, 1, member("nas", "a1"), 1),
			service(.2, 2, "10.0.0.5", "nas"), search(.3, 2, 1, member("nas", "jh.lin"), 0),
		), "0.301 jh.lin not_found app=nas ip=10.0.0.5"},

		{"密碼錯馬上又試一次的是服務自己。這種服務會記住人，之後十分鐘內沒有先查就登入的也是它，有兩個可能就不猜", join(
			service(0, 1, "10.0.0.5", "hedgedoc"), search(1, 1, 1, member("hedgedoc", "ming.wang"), 1),
			login(1.1, 2, "10.0.0.5", "ming.wang", 49), login(1.14, 3, "10.0.0.5", "ming.wang", 49),
			login(300, 4, "10.0.0.5", "ming.wang", 0), login(301, 5, "10.0.0.6", "ming.wang", 0), login(302, 6, "10.0.0.5", "jh.lin", 0),
			service(400, 7, "10.0.0.5", "wikijs"), search(401, 7, 1, member("wikijs", "ming.wang"), 1),
			login(401.1, 8, "10.0.0.5", "ming.wang", 49), login(401.14, 9, "10.0.0.5", "ming.wang", 49),
			login(500, 10, "10.0.0.5", "ming.wang", 0), login(700, 11, "10.0.0.5", "ming.wang", 0),
			accept(701, 12, "10.0.0.5"), sssd(701, 12), bind(701.1, 12, 1, "uid=ming.wang,{E}", 0),
			login(1007, 13, "10.0.0.5", "ming.wang", 0),
		), `1.13 ming.wang denied app=hedgedoc ip=10.0.0.5
			1.17 ming.wang denied app=hedgedoc ip=10.0.0.5
			300.03 ming.wang ok app=hedgedoc ip=10.0.0.5
			301.03 ming.wang ok ip=10.0.0.6
			302.03 jh.lin ok ip=10.0.0.5
			401.13 ming.wang denied app=wikijs ip=10.0.0.5
			401.17 ming.wang denied app=wikijs ip=10.0.0.5
			500.03 ming.wang ok ip=10.0.0.5
			700.03 ming.wang ok app=wikijs ip=10.0.0.5
			701.13 ming.wang ok app=unix-reader ip=10.0.0.5
			1007.03 ming.wang ok ip=10.0.0.5`},

		{"在同一條連線上登入的，查詢也用掉了", join(
			service(0, 1, "10.0.0.5", "mantis"), search(1, 1, 1, member("mantis", "ming.wang"), 1), bind(1.1, 1, 2, "uid=ming.wang,{E}", 0),
			login(1.2, 2, "10.0.0.5", "ming.wang", 0),
		), "1.13 ming.wang ok app=mantis ip=10.0.0.5\n1.23 ming.wang ok ip=10.0.0.5"},

		{"同一條連線上登入的，以連線的服務帳號為準，不看條件裡是誰的群組", join(
			service(0, 1, "10.0.0.5", "harbor"), search(1, 1, 1, member("gitlab", "ming.wang"), 1), bind(1.1, 1, 2, "uid=ming.wang,{E}", 0),
			login(1.2, 2, "10.0.0.5", "ming.wang", 0),
			service(2, 3, "10.0.0.5", "harbor"), search(3, 3, 1, member("wikijs", "jh.lin"), 1), login(3.1, 4, "10.0.0.5", "jh.lin", 0),
		), `1.13 ming.wang ok app=harbor ip=10.0.0.5
			1.23 ming.wang ok ip=10.0.0.5
			3.13 jh.lin ok app=wikijs ip=10.0.0.5`},

		{"服務在另一條連線上驗密碼，查詢一樣用掉了，別的服務的登入不會用掉它", join(
			service(0, 1, "10.0.0.5", "gitlab"), service(0, 2, "10.0.0.5", "gitlab"), service(0, 3, "10.0.0.5", "harbor"),
			search(1, 1, 1, member("gitlab", "ming.wang"), 1), bind(1.1, 3, 1, "uid=ming.wang,{E}", 0), bind(1.2, 2, 1, "uid=ming.wang,{E}", 0),
			login(1.3, 4, "10.0.0.5", "ming.wang", 0),
			search(2, 1, 2, member("gitlab", "jh.lin"), 1), bind(2.1, 3, 2, "uid=jh.lin,{E}", 0), login(2.2, 5, "10.0.0.5", "jh.lin", 0),
		), `1.13 ming.wang ok app=harbor ip=10.0.0.5
			1.23 ming.wang ok app=gitlab ip=10.0.0.5
			1.33 ming.wang ok ip=10.0.0.5
			2.13 jh.lin ok app=harbor ip=10.0.0.5
			2.23 jh.lin ok app=gitlab ip=10.0.0.5`},

		{"配最近的那次查詢，不管那個服務的連線是不是關了", join(
			service(0, 1, "10.0.0.5", "gitlab"), search(1, 1, 1, member("gitlab", "ming.wang"), 1), closed(1.1, 1),
			service(1.2, 2, "10.0.0.5", "harbor"), search(1.3, 2, 1, member("harbor", "ming.wang"), 1), closed(1.4, 2),
			login(1.5, 3, "10.0.0.5", "ming.wang", 0), login(1.6, 4, "10.0.0.5", "ming.wang", 0),
		), "1.53 ming.wang ok app=harbor ip=10.0.0.5\n1.63 ming.wang ok app=gitlab ip=10.0.0.5"},

		{"超過 5 秒、別的 IP、別人、沒查到的都不配", join(
			service(0, 1, "10.0.0.5", "gitlab"), search(1, 1, 1, member("gitlab", "ming.wang"), 1), search(1, 1, 2, member("gitlab", "jh.lin"), 0),
			login(2, 2, "10.0.0.6", "ming.wang", 0), login(3, 3, "10.0.0.5", "admin.wang", 0), login(3.5, 4, "10.0.0.5", "jh.lin", 0),
			login(6.002, 5, "10.0.0.5", "ming.wang", 0),
		), `1.001 jh.lin not_found app=gitlab ip=10.0.0.5
			2.03 ming.wang ok ip=10.0.0.6
			3.03 admin.wang ok ip=10.0.0.5
			3.53 jh.lin ok ip=10.0.0.5
			6.032 ming.wang ok ip=10.0.0.5`},

		{"剛好 5 秒還算，從按下登入開始算，不管 server 花多久", join(
			service(0, 1, "10.0.0.5", "gitlab"), search(1, 1, 1, member("gitlab", "ming.wang"), 1), accept(6.001, 2, "10.0.0.5"), `
			6.001 conn=2 op=0 BIND dn="uid=ming.wang,{E}" method=128
			9 conn=2 op=0 RESULT tag=97 err=49 qtime=0.000024 etime=2.999 text=`,
		), "9 ming.wang denied app=gitlab ip=10.0.0.5"},

		{"用 email 登入：找得到的配得到人，找不到的記 email", join(
			service(0, 1, "10.0.0.5", "wikijs"),
			search(1, 1, 1, "(&(memberOf=cn=app-wikijs,{G})(mail=admin.wang@example.org))", 1), login(1.1, 2, "10.0.0.5", "admin.wang", 0),
			search(2, 1, 2, "(|(uid=old.name@example.org)(mail=old.name@example.org))", 1), login(2.1, 3, "10.0.0.5", "new.name", 0),
			search(3, 1, 3, "(&(memberOf=cn=app-wikijs,{G})(mail=ghost@example.org))", 0),
		), `1.13 admin.wang ok app=wikijs ip=10.0.0.5
			2.13 new.name ok app=wikijs ip=10.0.0.5
			3.001 ghost@example.org not_found app=wikijs ip=10.0.0.5`},

		{"把密碼打在 email 那一格，就算裡面有 @ 也不能記下來", join(
			service(0, 1, "10.0.0.5", "wikijs"),
			search(1, 1, 1, "(&(memberOf=cn=app-wikijs,{G})(mail=P@ssw0rd))", 0), search(2, 1, 2, "(&(memberOf=cn=app-wikijs,{G})(mail=Welcome@123))", 0),
			search(3, 1, 3, "(&(memberOf=cn=app-wikijs,{G})(uid=Abc@1234))", 0), search(4, 1, 4, "(&(memberOf=cn=app-wikijs,{G})(mail=ghost@mail.example.org))", 0),
		), "4.001 ghost@mail.example.org not_found app=wikijs ip=10.0.0.5"},

		{"同時有用帳號查的和用 email 查的，先配帳號一樣的", join(
			service(0, 1, "10.0.0.5", "wikijs"), service(0, 2, "10.0.0.5", "gitlab"),
			search(1, 2, 1, member("gitlab", "ming.wang"), 1), search(1.1, 1, 1, "(mail=ming.wang@example.org)", 1),
			search(1.2, 1, 2, "(mail=someone@example.org)", 1),
			login(1.3, 3, "10.0.0.5", "ming.wang", 0), login(1.4, 4, "10.0.0.5", "ming.wang", 0),
		), "1.33 ming.wang ok app=gitlab ip=10.0.0.5\n1.43 ming.wang ok app=wikijs ip=10.0.0.5"},

		{"都是用 email 查的，先配 @ 前面和帳號一樣的", join(
			service(0, 1, "10.0.0.5", "wikijs"), service(0, 2, "10.0.0.5", "gitlab"),
			search(1, 1, 1, "(mail=ming.wang@example.org)", 1), search(1.1, 2, 1, "(mail=someone@example.org)", 1),
			login(1.2, 3, "10.0.0.5", "ming.wang", 0),
		), "1.23 ming.wang ok app=wikijs ip=10.0.0.5"},

		{"只有服務帳號查不到才算 not_found", join(
			accept(0, 1, "10.0.0.5"), search(0, 1, 0, member("gitlab", "jh.lin"), 0),
			login(1, 2, "10.0.0.5", "admin.wang", 0), search(2, 2, 1, member("gitlab", "jh.lin"), 0),
			service(3, 3, "10.0.0.5", "gitlab"), search(4, 3, 1, "(uid=jh.lin)", 0), search(5, 3, 2, "(&(memberOf=cn=sudo,{G})(uid=jh.lin))", 0),
		), "1.03 admin.wang ok ip=10.0.0.5"},

		{"查詢的條件：看群組認服務，排除的、模糊的、一次找好幾個人的都不是他打的帳號", join(
			service(0, 1, "10.0.0.5", "vpn-lookup"),
			search(1, 1, 1, "(&(!(uid=bot))(!(|(uid=x)(uid=y)))(UID=Jh.Lin)(memberof=CN=App-VPN, {G}))", 0),
			search(2, 1, 2, "(&(memberOf=cn=app-vpn,{G})(uid=*jh*))", 0), search(3, 1, 3, "(&(memberOf=cn=app-vpn,{G})(uid=*))", 0),
			search(4, 1, 4, "(&(memberOf=cn=app-vpn,{G})(|(uid=a1)(uid=a2)))", 0),
			search(5, 1, 5, `(&(memberOf=cn=app-vpn,{G})(uid=P@ss"w0rd\28))`, 0),
			search(6, 1, 6, "(&(|(memberOf=cn=app-harbor-admins,{G})(memberOf=cn=app-vpn,{G}))(uid=jh.lin))", 0),
			search(7, 1, 7, "(&(|(memberOf=cn=app-vpn,{G})(memberOf=cn=app-harbor-admins,{G}))(uid=jh.lin))", 0),
			search(8, 1, 8, "(&(|(memberOf=cn=app-gitlab,{G})(memberOf=cn=app-harbor,{G}))(uid=jh.lin))", 0),
			search(9, 1, 9, "(&(memberOf=cn=app-vpn,{G})(|(uid=jh.lin)(uid=JH.Lin)))", 0),
		), `1.001 jh.lin not_found app=vpn ip=10.0.0.5
			6.001 jh.lin not_found app=vpn ip=10.0.0.5
			7.001 jh.lin not_found app=vpn ip=10.0.0.5
			8.001 jh.lin not_found app=gitlab ip=10.0.0.5
			9.001 jh.lin not_found app=vpn ip=10.0.0.5`},

		{"search base 不存在也是找不到，查詢失敗的不算", join(
			service(0, 1, "10.0.0.5", "gitlab"), `
			1 conn=1 op=1 SRCH base="ou=old,{B}" scope=2 deref=0 filter="`+member("gitlab", "ming.wang")+`"
			1.1 conn=1 op=1 SEARCH RESULT tag=101 err=32 qtime=0.000001 etime=0.000024 nentries=0 text=
			2 conn=1 op=2 SRCH base="{B}" scope=2 deref=0 filter="`+member("gitlab", "ming.wang")+`"
			2.1 conn=1 op=2 SEARCH RESULT tag=101 err=3 qtime=0.000001 etime=0.000024 nentries=0 text=`,
		), "1.1 ming.wang not_found app=gitlab ip=10.0.0.5"},

		{"主機記得這個人，沒有再查一次就直接驗密碼，還是認得出是主機", join(
			accept(0, 1, "10.0.0.8"), sssd(.001, 1), bind(.002, 1, 1, "uid=ming.wang,{E}", 49), closed(.1, 1),
			accept(9, 2, "10.0.0.8"), bind(9.002, 2, 0, "uid=ming.wang,{E}", 49), closed(9.1, 2), // 別的東西直接連進來的
			accept(20, 3, "10.0.0.8"), sssd(20.001, 3), bind(20.002, 3, 1, "uid=ming.wang,{E}", 0),
			`21 conn=3 op=2 PASSMOD old new
			21.01 conn=3 op=2 RESULT oid= err=0 qtime=0.000010 etime=0.010000 text=`, closed(22, 3),
		), `0.032 ming.wang denied app=unix-reader ip=10.0.0.8
			9.032 ming.wang denied ip=10.0.0.8
			20.032 ming.wang ok app=unix-reader ip=10.0.0.8
			21.01 ming.wang password_changed app=unix-reader ip=10.0.0.8 by=self`},

		{"服務用 DN 查不到人、接著用 email 找，是它自己在檢查，不是有人想登入", join(
			service(0, 1, "10.0.0.5", "gitlab"), `
			1 conn=1 op=1 SRCH base="uid=ming.wang,{E}" scope=0 deref=0 filter="(memberOf=cn=app-gitlab,{G})"
			1 conn=1 op=1 SRCH attr=dn uid cn mail
			1.001 conn=1 op=1 SEARCH RESULT tag=101 err=0 qtime=0.000003 etime=0.000155 nentries=0 text=`,
			search(1.002, 1, 2, "(&(|(mail=ming.wang@example.org)(email=ming.wang@example.org))(memberOf=cn=app-gitlab,{G}))", 0),
			search(20, 1, 3, "(&(mail=jh.lin@example.org)(memberOf=cn=app-gitlab,{G}))", 0),
		), "20.001 jh.lin@example.org not_found app=gitlab ip=10.0.0.5"},

		{"整批同步的不記，同時真的想登入的那筆還在", join(
			service(0, 1, "10.0.0.5", "openproject"), search(.9, 1, 1, member("openproject", "a1"), 0),
			search(1, 1, 2, member("openproject", "a2"), 1), search(1.1, 1, 3, member("openproject", "a3"), 0),
			service(1.1, 2, "10.0.0.5", "openproject"), search(1.2, 2, 1, member("openproject", "jh.lin"), 0),
			search(1.3, 1, 4, member("openproject", "a4"), 1), search(1.4, 1, 5, member("openproject", "a5"), 0),
			search(30, 1, 6, member("openproject", "a6"), 0), closed(31, 1),
		), "1.201 jh.lin not_found app=openproject ip=10.0.0.5"},

		{"剛好一分鐘查了 5 個人，也是整批同步", join(
			service(0, 1, "10.0.0.5", "openproject"), search(1, 1, 1, member("openproject", "a1"), 0), search(16, 1, 2, member("openproject", "a2"), 0),
			search(31, 1, 3, member("openproject", "a3"), 0), search(46, 1, 4, member("openproject", "a4"), 0), search(61, 1, 5, member("openproject", "a5"), 0),
		), ""},

		{"那一批裡有人接著登入，不算他就不到 5 個人，整批都放回來", join(
			service(0, 1, "10.0.0.5", "openproject"), search(1, 1, 1, member("openproject", "a1"), 0), search(20, 1, 2, member("openproject", "a2"), 0),
			search(30, 1, 3, member("openproject", "a3"), 1), search(40, 1, 4, member("openproject", "a4"), 0),
			search(60.5, 1, 5, member("openproject", "b1"), 1), login(64, 2, "10.0.0.5", "b1", 0),
		), `1.001 a1 not_found app=openproject ip=10.0.0.5
			20.001 a2 not_found app=openproject ip=10.0.0.5
			40.001 a4 not_found app=openproject ip=10.0.0.5
			64.03 b1 ok app=openproject ip=10.0.0.5`},

		// m 也在前面那一批裡，那一批不受 b1 影響，所以只放回後面的 n2、n3、n4
		{"兩批連在一起，只放回不夠 5 個人的那一批", join(
			service(0, 1, "10.0.0.5", "openproject"), search(1, 1, 1, member("openproject", "x1"), 0), search(2, 1, 2, member("openproject", "x2"), 0),
			search(3, 1, 3, member("openproject", "x3"), 0), search(4, 1, 4, member("openproject", "x4"), 0), search(60.5, 1, 5, member("openproject", "m"), 0),
			search(80, 1, 6, member("openproject", "n2"), 0), search(90, 1, 7, member("openproject", "n3"), 0), search(100, 1, 8, member("openproject", "n4"), 0),
			search(120.3, 1, 9, member("openproject", "b1"), 1), login(124, 2, "10.0.0.5", "b1", 0),
		), `80.001 n2 not_found app=openproject ip=10.0.0.5
			90.001 n3 not_found app=openproject ip=10.0.0.5
			100.001 n4 not_found app=openproject ip=10.0.0.5
			124.03 b1 ok app=openproject ip=10.0.0.5`},

		{"那一批裡有人接著登入，不算他還是有 5 個人，一樣是整批同步", join(
			service(0, 1, "10.0.0.5", "openproject"), search(1, 1, 1, member("openproject", "a1"), 0), search(20, 1, 2, member("openproject", "a2"), 0),
			search(40, 1, 3, member("openproject", "a3"), 0), search(55, 1, 4, member("openproject", "a4"), 0), search(60, 1, 5, member("openproject", "a5"), 0),
			search(64, 1, 6, member("openproject", "b1"), 1), login(64.1, 2, "10.0.0.5", "b1", 0),
		), "64.13 b1 ok app=openproject ip=10.0.0.5"},

		// b1 登入之後那一批剩 4 個人，都要放回來。a4、a5 是兩分鐘前那一批的，和它們同一批的已經忘了，不能跟著放回來
		{"很久以前那一批，不會因為後來有人登入又跑出來", join(
			service(0, 1, "10.0.0.5", "openproject"),
			search(1, 1, 1, member("openproject", "a1"), 0), search(1.2, 1, 2, member("openproject", "a2"), 0), search(1.4, 1, 3, member("openproject", "a3"), 0),
			search(1.6, 1, 4, member("openproject", "a4"), 0), search(1.8, 1, 5, member("openproject", "a5"), 0),
			search(126.45, 1, 6, member("openproject", "b1"), 1), search(126.46, 1, 7, member("openproject", "b2"), 0), search(126.47, 1, 8, member("openproject", "b3"), 0),
			search(126.48, 1, 9, member("openproject", "b4"), 0), search(126.49, 1, 10, member("openproject", "b5"), 0),
			login(126.5, 2, "10.0.0.5", "b1", 0),
		), `126.461 b2 not_found app=openproject ip=10.0.0.5
			126.471 b3 not_found app=openproject ip=10.0.0.5
			126.481 b4 not_found app=openproject ip=10.0.0.5
			126.491 b5 not_found app=openproject ip=10.0.0.5
			126.53 b1 ok app=openproject ip=10.0.0.5`},

		{"同一條連線查了很多人，但是都有接著登入，就不是同步", join(
			service(0, 1, "10.0.0.5", "gitlab"),
			search(1, 1, 1, member("gitlab", "a1"), 1), login(1.1, 2, "10.0.0.5", "a1", 0),
			search(2, 1, 2, member("gitlab", "a2"), 1), login(2.1, 3, "10.0.0.5", "a2", 0),
			search(3, 1, 3, member("gitlab", "a3"), 1), login(3.1, 4, "10.0.0.5", "a3", 0),
			search(4, 1, 4, member("gitlab", "a4"), 1), login(4.1, 5, "10.0.0.5", "a4", 0),
			search(5, 1, 5, member("gitlab", "jh.lin"), 0),
		), `1.13 a1 ok app=gitlab ip=10.0.0.5
			2.13 a2 ok app=gitlab ip=10.0.0.5
			3.13 a3 ok app=gitlab ip=10.0.0.5
			4.13 a4 ok app=gitlab ip=10.0.0.5
			5.001 jh.lin not_found app=gitlab ip=10.0.0.5`},

		{"五個人同時登入，先全部查完才一個一個登入，也不是同步", join(
			service(0, 1, "10.0.0.5", "gitlab"),
			search(1, 1, 1, member("gitlab", "jh.lin"), 0), search(1.1, 1, 2, member("gitlab", "a2"), 1), search(1.2, 1, 3, member("gitlab", "a3"), 1),
			search(1.3, 1, 4, member("gitlab", "a4"), 1), search(1.4, 1, 5, member("gitlab", "a5"), 1),
			login(2, 2, "10.0.0.5", "a2", 0), login(2.1, 3, "10.0.0.5", "a3", 0), login(2.2, 4, "10.0.0.5", "a4", 0), login(2.3, 5, "10.0.0.5", "a5", 0),
		), `1.001 jh.lin not_found app=gitlab ip=10.0.0.5
			2.03 a2 ok app=gitlab ip=10.0.0.5
			2.13 a3 ok app=gitlab ip=10.0.0.5
			2.23 a4 ok app=gitlab ip=10.0.0.5
			2.33 a5 ok app=gitlab ip=10.0.0.5`},

		{"超過一分鐘、同一個人一直試、分開的連線，都不是同步", join(
			service(0, 1, "10.0.0.5", "gitlab"), search(1, 1, 1, member("gitlab", "a1"), 0), search(20, 1, 2, member("gitlab", "a2"), 0),
			search(40, 1, 3, member("gitlab", "a3"), 0), search(60, 1, 4, member("gitlab", "a4"), 0), search(61.5, 1, 5, member("gitlab", "a5"), 0),
			search(62, 1, 6, member("gitlab", "a5"), 0), search(63, 1, 7, member("gitlab", "a5"), 0),
			service(63, 2, "10.0.0.5", "gitlab"), search(64, 2, 1, member("gitlab", "a6"), 0),
		), `1.001 a1 not_found app=gitlab ip=10.0.0.5
			20.001 a2 not_found app=gitlab ip=10.0.0.5
			40.001 a3 not_found app=gitlab ip=10.0.0.5
			60.001 a4 not_found app=gitlab ip=10.0.0.5
			61.501 a5 not_found app=gitlab ip=10.0.0.5
			62.001 a5 not_found app=gitlab ip=10.0.0.5
			63.001 a5 not_found app=gitlab ip=10.0.0.5
			64.001 a6 not_found app=gitlab ip=10.0.0.5`},

		{"選錯組織的 DN 不一樣，不會算到本人頭上", join(
			accept(0, 1, "10.0.0.5"),
			bind(0, 1, 0, "uid=ming.wang,ou=branch,{B}", 49), bind(1, 1, 1, "uid=ming.wang,ou=branch,{B}", 49), bind(2, 1, 2, "uid=ming.wang,ou=branch,{B}", 49),
			bind(3, 1, 3, "uid=ming.wang,ou=branch,{B}", 49), bind(4, 1, 4, "uid=ming.wang,ou=branch,{B}", 49), bind(5, 1, 5, "UID=Ming.Wang, {E}", 49),
		), `0.03 ming.wang denied ip=10.0.0.5
			1.03 ming.wang denied ip=10.0.0.5
			2.03 ming.wang denied ip=10.0.0.5
			3.03 ming.wang denied ip=10.0.0.5
			4.03 ming.wang denied ip=10.0.0.5 locks
			5.03 ming.wang denied ip=10.0.0.5`},

		// 在真的 slapd 上試過：全形和多的空白都算同一個人，密碼對的時候 mech= 那一行會寫真正的 DN
		{"全形、大寫、多的空白是同一個人", `
			0 conn=1 op=0 BIND dn="uid=ｍｉｎｇ．ｗａｎｇ,{E}" method=128
			0.03 conn=1 op=0 RESULT tag=97 err=49 qtime=0.000006 etime=0.017332 text=
			1 conn=1 op=1 BIND dn="uid=JH.Lin\20,ou=HQ,{B}" method=128
			1.02 conn=1 op=1 BIND dn="uid=jh.lin,{E}" mech=SIMPLE bind_ssf=0 ssf=0
			1.03 conn=1 op=1 RESULT tag=97 err=0 qtime=0.000002 etime=0.009489 text=
		`, "0.03 ming.wang denied\n1.03 jh.lin ok"},

		// 下面兩個的寫法都在真的 slapd 上一個一個試過，看失敗有沒有記在本人頭上
		{"slapd 當成同一個人的寫法，失敗要算在一起", join(
			accept(0, 1, "10.0.0.5"),
			bind(0, 1, 0, "uid=ｍｉｎｇ．ｗａｎｇ,{E}", 49), bind(1, 1, 1, `uid=\20 Ming.Wang \20,{E}`, 49), bind(2, 1, 2, "uid=ming.wang\u3000,{E}", 49),
			bind(3, 1, 3, "uid=ming.wang,ou=ｈｑ,{B}", 49), bind(4, 1, 4, "uid=ming.wang,ou=hq,DC=EXAMPLE,dc=Org", 49),
		), `0.03 ming.wang denied ip=10.0.0.5
			1.03 ming.wang denied ip=10.0.0.5
			2.03 ming.wang denied ip=10.0.0.5
			3.03 ming.wang denied ip=10.0.0.5
			4.03 ming.wang denied ip=10.0.0.5 locks`},

		{"dc 後面藏了東西，slapd 還是當成同一個人，不能就這樣躲掉", join(
			accept(0, 1, "10.0.0.5"),
			bind(0, 1, 0, `uid=ming.wang,{E}\00`, 49), bind(1, 1, 1, `uid=ming.wang,{E}\00abc`, 49), bind(2, 1, 2, `uid=ming.wang,ou=hq,dc=example\00x,dc=org\00\0A`, 49),
			bind(3, 1, 3, `uid=ming.wang,{E}\00`, 49), bind(4, 1, 4, `uid=ming.wang,{E}\00`, 49), bind(5, 1, 5, "uid=ming.wang,{E}", 49),
		), `0.03 ming.wang denied ip=10.0.0.5
			1.03 ming.wang denied ip=10.0.0.5
			2.03 ming.wang denied ip=10.0.0.5
			3.03 ming.wang denied ip=10.0.0.5
			4.03 ming.wang denied ip=10.0.0.5 locks
			5.03 ming.wang locked ip=10.0.0.5`},

		{"藏了換行、tab 或看不見的字，slapd 當作別人，不能算到本人頭上", join(
			accept(0, 1, "10.0.0.5"),
			bind(0, 1, 0, `uid=ming.wang\0A,{E}`, 49), bind(1, 1, 1, `uid=\0Aming.wang,{E}`, 49), bind(2, 1, 2, `uid=ming.wang\09,{E}`, 49),
			bind(3, 1, 3, `uid=ming.wang,ou=hq\0A,{B}`, 49), bind(4, 1, 4, `uid=ming.wang,ou=hq,dc=example\0D,dc=org`, 49),
			bind(5, 1, 5, "uid=ming.wang\u200b,{E}", 49), bind(6, 1, 6, "uid=ming.wang\u00ad,{E}", 49), bind(7, 1, 7, "uid=ming.wang\x7f,{E}", 49),
			bind(8, 1, 8, "uid=ming.wang\u2028,{E}", 49), bind(9, 1, 9, "uid=ming.wang\u0085,{E}", 49), bind(10, 1, 10, "uid=ming.wang,ou=hq\u2028,{B}", 49),
			bind(11, 1, 11, `uid=ming.wang\00,{E}`, 49), bind(12, 1, 12, `uid=ming.wang,ou=hq\00,{B}`, 49),
			bind(13, 1, 13, "uid=ming.wang,{E}", 49),
		), "13.03 ming.wang denied ip=10.0.0.5"},

		{"值裡面的全形符號不是 DN 的分隔，slapd 當作別人", join(
			accept(0, 1, "10.0.0.5"),
			bind(0, 1, 0, "uid=ming.wang＼20,{E}", 49), bind(1, 1, 1, `uid=ming.wang，ou\3Demployees,{B}`, 49),
			bind(2, 1, 2, `uid=ming.wang＋cn\3Dx,{E}`, 49), bind(3, 1, 3, "uid=ming.wang＼,{E}", 49),
		), ""},

		// 前面幾行是在真的 server 上用 ldapi 連進去寫的
		{"server 上的 root 用 ldapi 改密碼，看不出是誰", `
			0 conn=1 fd=14 ACCEPT from PATH=/run/slapd/ldapi (PATH=/run/slapd/ldapi)
			0 conn=1 op=0 BIND dn="" method=163
			0.001 conn=1 op=0 RESULT tag=97 err=14 qtime=0.000008 etime=0.000086 text=SASL(0): successful result:
			0.002 conn=1 op=1 BIND dn="" method=163
			0.003 conn=1 op=1 BIND authcid="gidNumber=0+uidNumber=0,cn=peercred,cn=external,cn=auth" authzid="gidNumber=0+uidNumber=0,cn=peercred,cn=external,cn=auth"
			0.004 conn=1 op=1 BIND dn="gidNumber=0+uidNumber=0,cn=peercred,cn=external,cn=auth" mech=EXTERNAL bind_ssf=0 ssf=71
			0.005 conn=1 op=1 RESULT tag=97 err=0 qtime=0.000004 etime=0.000071 text=
			1 conn=1 op=2 EXT oid=1.3.6.1.4.1.4203.1.11.1
			1 conn=1 op=2 PASSMOD id="uid=jh.lin,{E}" new
			1.1 conn=1 op=2 RESULT oid= err=0 qtime=0.000004 etime=0.025122 text=
		`, "1.1 jh.lin password_changed ip=local"},

		// 也是真的 log。-D 後面可以隨便打，mech= 那一行才是真的登入成誰
		{"用 ldapi 登入的時候說自己是別人，不能當成那個人", `
			0 conn=1 op=0 BIND dn="uid=ming.wang,{E}" method=163
			0.001 conn=1 op=0 BIND authcid="gidNumber=0+uidNumber=0,cn=peercred,cn=external,cn=auth" authzid="gidNumber=0+uidNumber=0,cn=peercred,cn=external,cn=auth"
			0.001 conn=1 op=0 BIND dn="gidNumber=0+uidNumber=0,cn=peercred,cn=external,cn=auth" mech=EXTERNAL bind_ssf=0 ssf=71
			0.001 conn=1 op=0 RESULT tag=97 err=0 qtime=0.000004 etime=0.001136 text=
			0.001 conn=1 fd=15 ACCEPT from PATH=/run/slapd/ldapi (PATH=/run/slapd/ldapi)
			1 conn=2 op=0 BIND dn="uid=ming.wang,{E}" method=163
			1.001 conn=2 op=0 RESULT tag=97 err=14 qtime=0.000008 etime=0.000086 text=SASL(0): successful result:
			1.001 conn=2 fd=15 ACCEPT from PATH=/run/slapd/ldapi (PATH=/run/slapd/ldapi)
		`, ""},

		{"改密碼的 id 被切斷，不知道是改誰的，不能當成改自己的", join(
			login(0, 1, "10.0.0.5", "mgr.mei", 0), `
			1 conn=1 op=1 EXT oid=1.3.6.1.4.1.4203.1.11.1
			1 conn=1 op=1 PASSMOD id="uid=jh.lin
			,ou=hq,{B}" new
			1.1 conn=1 op=1 RESULT oid= err=0 qtime=0.000004 etime=0.025122 text=
			2 conn=1 op=2 EXT oid=1.3.6.1.4.1.4203.1.11.1
			2 conn=1 op=2 PASSMOD id="" old new
			2.1 conn=1 op=2 RESULT oid= err=0 qtime=0.000004 etime=0.025122 text=`,
		), "0.03 mgr.mei ok ip=10.0.0.5\n2.1 mgr.mei password_changed ip=10.0.0.5 by=self"},

		{"服務帳號的密碼被改掉也記，之後登不進去才知道為什麼", join(
			login(0, 1, "10.0.0.5", "admin.wang", 0), `
			1 conn=1 op=1 EXT oid=1.3.6.1.4.1.4203.1.11.1
			1 conn=1 op=1 PASSMOD id="cn=harbor,{S}" new
			1.1 conn=1 op=1 RESULT oid= err=0 qtime=0.000004 etime=0.025122 text=`,
		), "0.03 admin.wang ok ip=10.0.0.5\n1.1 cn=harbor password_changed ip=10.0.0.5 by=admin.wang"},

		{"要改密碼和要查人的還沒有結果就斷線，沒有東西要記", join(
			service(0, 1, "10.0.0.5", "gitlab"), `
			1 conn=1 op=1 SRCH base="{B}" scope=2 deref=0 filter="`+member("gitlab", "jh.lin")+`"
			1 conn=1 op=2 MOD dn="uid=jh.lin,{E}"
			1 conn=1 op=2 MOD attr=userPassword`, closed(1.1, 1),
		), ""},

		{"不是人的不記", join(
			accept(0, 1, "10.0.0.5"), bind(0, 1, 0, "", 0), bind(1, 1, 1, "ou=zzz,{S}", 49), bind(2, 1, 2, "cn=jh.lin+uid=jh.lin,{E}", 49),
			bind(3, 1, 3, "cn=x,ou=sub,{B}", 49), bind(4, 1, 4, "uid=has space,{E}", 49), bind(5, 1, 5, "uid="+strings.Repeat("a", 65)+",{E}", 49),
			bind(6, 1, 6, "ou=hq,{B}", 49), bind(7, 1, 7, "亂打", 34), bind(8, 1, 8, "uid=a,ou="+strings.Repeat("b", maxDN)+",{B}", 49),
			bind(9, 1, 9, `uid=a,ou=\1B[31m,{B}`, 49), bind(10, 1, 10, `uid=a,ou=\E2\80\AE,{B}`, 49),
		), ""},

		{"換了身分之後，做的事算新的那個人", join(
			login(0, 1, "10.0.0.5", "mgr.mei", 0), bind(1, 1, 1, "uid=desk.lee,{E}", 49), `
			2 conn=1 op=2 EXT oid=1.3.6.1.4.1.4203.1.11.1
			2 conn=1 op=2 PASSMOD id="uid=jh.lin,{E}" new
			2.1 conn=1 op=2 RESULT oid= err=0 qtime=0.000004 etime=0.025122 text=`,
		), "0.03 mgr.mei ok ip=10.0.0.5\n1.03 desk.lee denied ip=10.0.0.5\n2.1 jh.lin password_changed ip=10.0.0.5"},
	} {
		t.Run(x.name, func(t *testing.T) {
			var want []string
			for l := range strings.Lines(x.want) {
				want = append(want, strings.TrimSpace(l))
			}
			if got := run(t, c, script(x.log)).String(); got != strings.Join(want, "\n") {
				t.Errorf("得到：\n%s\n應該是：\n%s", got, strings.Join(want, "\n"))
			}
		})
	}
}
