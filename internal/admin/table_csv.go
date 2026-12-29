package admin

import (
	"encoding/csv"
	"net/http"
	"strings"
)

// sendCSV 送出一個 Excel 打得開的檔案。開頭有 BOM，Excel 才知道是 UTF-8，不然中文是亂碼。
func sendCSV(w http.ResponseWriter, name string, head []string, rows [][]string) error {
	h := w.Header()
	h.Set("Content-Type", "text/csv; charset=utf-8")
	h.Set("Content-Disposition", `attachment; filename="`+name+`"`)
	if _, err := w.Write([]byte(bom)); err != nil {
		return nil // 他自己先關掉了
	}
	out := csv.NewWriter(w)
	out.UseCRLF = true
	for _, row := range append([][]string{head}, rows...) {
		safe := make([]string, len(row))
		for i, x := range row {
			safe[i] = plainCell(x)
		}
		if err := out.Write(safe); err != nil {
			return nil
		}
	}
	out.Flush()
	return nil
}

const bom = "\ufeff"

// formula 是 Excel 會當成公式的開頭。全形的在日文和中文的 Excel 也算。
const formula = "=+-@\t\r\n＝＋－＠" // lang:same

// plainCell 讓試算表把它當成字。值是別人填的，不能打開檔案就執行。
func plainCell(s string) string {
	if s != "" && strings.ContainsRune(formula, []rune(s)[0]) {
		return "'" + s
	}
	return s
}
