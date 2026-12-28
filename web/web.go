// Package web 把畫面的模板、CSS、JavaScript 和字型包進執行檔，部署時只要帶一個檔案。
package web

import "embed"

// FS 裡有 templates/ 和 static/。
//
//go:embed all:templates static
var FS embed.FS
