package desk

import (
	"bytes"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"image/jpeg"
	"image/png"
	"slices"
	"strings"

	"ldapdesk/internal/fields"
	"ldapdesk/internal/lang"
)

// 照片、憑證這種不能打字填的欄位。

// maxFile 是一個檔案最大多少。整個群組的人每次都會一起讀回來，放大的檔案會拖慢每一頁。
const maxFile = 512 << 10

// File 是一個欄位裡的一個檔案。
type File struct {
	ID    string // 指定要刪哪一個，認的是內容
	About string // 大小，憑證的話還有是誰的、什麼時候到期
	Image bool
	Data  string
}

// FileCell 是放檔案的一個欄位。
type FileCell struct {
	Cell
	Of    string // 是誰的
	Files []File
}

// Files 是一個欄位裡的全部檔案。
func (d *Desk) Files(entry, key string) (*FileCell, error) {
	x, err := d.read(entry, nil)
	if err != nil {
		return nil, err
	}
	f, err := x.file(key)
	if err != nil {
		return nil, err
	}
	out := &FileCell{Cell: x.cell(f), Of: x.name()}
	for _, v := range x.values(f.Attr()) {
		out.Files = append(out.Files, File{ID: fileID(v), About: aboutFile(d.cfg.Lang, v), Image: isImage(v), Data: v})
	}
	return out, nil
}

// file 找出可以放檔案的欄位。
func (x *sheet) file(key string) (*fields.Field, error) {
	x.layout = append(x.schema.Layout(x.sort, fields.Chosen(x.d.cfg, x.sort)), x.schema.Layout(x.sort, fields.Everything(x.d.cfg.Lang, x.sort))...)
	f := x.field(key)
	if f == nil || isSecret(f.Attr()) || !x.can(f) {
		return nil, refuse(NotNow, "此資料不能有%s", "This entry can't have %s", key)
	}
	if _, to := x.fixed(f); to != ToFile {
		return nil, refuse(NotNow, "%s不是檔案", "%s isn't a file", named(x.d.cfg.Lang, f.Label))
	}
	return f, nil
}

func fileID(v string) string {
	sum := sha256.Sum256([]byte(v))
	return hex.EncodeToString(sum[:8])
}

func isImage(v string) bool { return strings.HasPrefix(v, "\xff\xd8\xff") }

func aboutFile(l lang.Lang, v string) string {
	size := fmt.Sprintf("%d bytes", len(v))
	if len(v) >= 10_000 {
		size = fmt.Sprintf("%d KB", len(v)>>10)
	}
	if c, err := x509.ParseCertificate([]byte(v)); err == nil {
		return l.T("憑證%s，到期日%s", "Certificate %s, expires %s", c.Subject.String(), c.NotAfter.Format("2006-01-02"))
	}
	if isImage(v) {
		if c, err := jpeg.DecodeConfig(strings.NewReader(v)); err == nil {
			return l.T("%d×%d，%s", "%d×%d, %s", c.Width, c.Height, size)
		}
	}
	return size
}

// AddFile 放一個檔案進去。照片只留一張，新的會換掉舊的，其他的會多一個。
func (d *Desk) AddFile(entry, key string, data []byte) (*Plan, error) {
	return d.changeFile(entry, key, func(f *fields.Field, now []string) ([]string, error) {
		v, err := cleanFile(f, data)
		if err != nil {
			return nil, wrongInput("file", "%s", "%s", err)
		}
		if f.Kind == fields.Picture || !f.Many {
			return []string{v}, nil
		}
		return union(now, []string{v}), nil
	})
}

// RemoveFile 拿掉一個檔案。
func (d *Desk) RemoveFile(entry, key, id string) (*Plan, error) {
	return d.changeFile(entry, key, func(_ *fields.Field, now []string) ([]string, error) {
		left := slices.DeleteFunc(slices.Clone(now), func(v string) bool { return fileID(v) == id })
		if len(left) == len(now) {
			return nil, refuse(NotNow, "檔案已不存在", "The file no longer exists")
		}
		return left, nil
	})
}

func (d *Desk) changeFile(entry, key string, change func(*fields.Field, []string) ([]string, error)) (*Plan, error) {
	return d.plan(func() (*Plan, error) {
		x, err := d.read(entry, nil)
		if err != nil {
			return nil, err
		}
		f, err := x.file(key)
		if err != nil {
			return nil, err
		}
		before := x.values(f.Attr())
		now, err := change(f, before)
		if err != nil {
			return nil, err
		}
		if sameValues(before, now) {
			return nil, refuse(NotNow, "與目前的檔案相同", "Same as the current file")
		}
		c := &changing{sheet: x, now: map[string][]string{f.Attr(): now}, edited: []*fields.Field{f}}
		l, will := d.cfg.Lang, []string(nil)
		for _, v := range minus(before, now) {
			will = append(will, l.T("%s移除%s", "Remove from %s: %s", named(l, f.Label), aboutFile(l, v)))
		}
		for _, v := range minus(now, before) {
			will = append(will, l.T("%s新增%s", "Add to %s: %s", named(l, f.Label), aboutFile(l, v)))
		}
		if err := c.complete(); err != nil {
			return nil, err
		}
		plan := x.plan()
		plan.Will = will
		plan.steps = []step{c.save(d.oneLine(will))}
		return plan, nil
	})
}

// cleanFile 檢查檔案，並換成 LDAP 要的格式：照片是 JPEG，憑證是 DER。
func cleanFile(f *fields.Field, data []byte) (string, error) {
	switch {
	case len(data) == 0:
		return "", lang.Err("請選擇檔案", "Select a file")
	case bytes.Contains(data, []byte("PRIVATE KEY")):
		return "", lang.Err("檔案含有私鑰，不能存入 LDAP。請改用只含憑證的檔案", "This file contains a private key and can't be stored in LDAP. Use a file with only the certificate")
	case f.Kind == fields.Picture && bytes.HasPrefix(data, []byte("\x89PNG")):
		size, err := png.DecodeConfig(bytes.NewReader(data))
		if err == nil && size.Width*size.Height > 25_000_000 { // 檔案很小，打開來也可能吃掉全部的記憶體
			return "", lang.Err("圖片尺寸過大，請先縮小", "The image dimensions are too large. Resize it first")
		}
		img, err := png.Decode(bytes.NewReader(data))
		var out bytes.Buffer
		if err == nil {
			err = jpeg.Encode(&out, img, nil)
		}
		if err != nil {
			return "", lang.Err("無法讀取此 PNG，請改用其他圖片", "Can't read this PNG. Use another image")
		}
		data = out.Bytes()
	case f.Kind == fields.Picture:
		if _, err := jpeg.DecodeConfig(bytes.NewReader(data)); err != nil {
			return "", lang.Err("照片須為 JPEG 或 PNG", "The photo must be a JPEG or PNG")
		}
	case strings.HasPrefix(strings.ToLower(f.Attr()), "usercertificate"):
		if p, _ := pem.Decode(data); p != nil {
			data = p.Bytes
		}
		if _, err := x509.ParseCertificate(data); err != nil {
			return "", lang.Err("不是憑證檔，須為 .pem、.crt 或 .der", "Not a certificate. Use a .pem, .crt, or .der file")
		}
	}
	if len(data) > maxFile {
		return "", lang.Err("檔案過大，上限 %d KB", "The file is too large. The limit is %d KB", maxFile>>10)
	}
	return string(data), nil
}
