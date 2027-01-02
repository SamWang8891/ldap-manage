# 其他腳本共用的，不用自己執行。每台不一樣的在 settings.sh
. "$(dirname "$0")/settings.sh"
LC_ALL=C; export LC_ALL
NOBODY='一個人都沒看到，不算檢查過。看 settings.sh 最後兩行對不對'
NOT_DONE='沒有讀完，這次不算檢查過，所以不印結果。看上面的錯誤，修好再跑一次'

# dump 從資料庫讀符合條件的每一筆，一個值一行。不用 ldapsearch，因為用 ldapi 登入的就算是 root，一次也只拿得到 500 筆，
# 分頁加起來也是：slapd 只有對 cn=admin 不限制。
# 管線只知道最後一個指令成不成功，所以最後一行印 end 和結束碼。讀的人沒有看到 end 0，就是中途斷了，不能說沒有問題
dump() { $RUN slapcat -o ldif-wrap=no -b "$BASE" -a "$1" ${SLAPCAT_ARGS:-} </dev/null; printf '\nend %s\n' $?; }

# ask 用 root 的身分問 slapd。後面接 ldapsearch 的參數，有沒有成功看結束碼，32 是沒有這一筆
ask() { $RUN ldapsearch -Q -LLL -o ldif-wrap=no -Y EXTERNAL -H "$LDAPI" "$@" </dev/null; }

# values 從 ask 的結果拿出一個欄位的每一個值，一行一個。兩個冒號的是 base64
values() {
  while IFS= read -r line; do case $line in
    "$1: "*) printf '%s\n' "${line#*: }";;
    "$1:: "*) printf %s "${line#*:: }" | base64 -d; echo;;
  esac; done
}

# same_dn 把 DN 寫成一樣的樣子才能比：小寫，逗號後面沒有空格
same_dn() { printf '%s\n' "$1" | tr A-Z a-z | sed 's/, */,/g'; }
