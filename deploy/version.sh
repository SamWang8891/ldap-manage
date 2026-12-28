#!/bin/sh
# 印出 VERSION 寫的是哪一版，和它是不是還沒發過。給 .github/workflows/ci.yml 用，要在專案的最上層跑
set -eu
v=$(cat VERSION)
[ "$(printf '%s\n' "$v" | wc -l)" -eq 1 ] && printf '%s\n' "$v" | grep -qxE '(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)' || { echo "VERSION 要寫成 1.2.3 這樣，現在是「$v」" >&2; exit 1; }
# 問不到的話就停下來，不能當成沒有發過，不然會蓋掉已經發出去的 image
found=$(gh api "repos/$GITHUB_REPOSITORY/git/matching-refs/tags/v$v" --jq '.[].ref')
new=true
for ref in $found; do [ "$ref" != "refs/tags/v$v" ] || new=false; done # v1.2.3 也會找到 v1.2.30
printf 'tag=v%s\nnew=%s\n' "$v" "$new"
