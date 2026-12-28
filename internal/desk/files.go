package desk

import (
	"bytes"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"image/jpeg"
	"image/png"
	"slices"
	"strings"

	"ldapdesk/internal/fields"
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
		out.Files = append(out.Files, File{ID: fileID(v), About: aboutFile(v), Image: isImage(v), Data: v})
	}
	return out, nil
}

// file 找出可以放檔案的欄位。
func (x *sheet) file(key string) (*fields.Field, error) {
	x.layout = append(x.schema.Layout(x.sort, fields.Chosen(x.d.cfg, x.sort)), x.schema.Layout(x.sort, fields.Everything(x.sort))...)
	f := x.field(key)
	if f == nil || isSecret(f.Attr()) || !x.can(f) {
		return nil, notNow("這筆資料不能有 " + key)
	}
	if _, to := x.fixed(f); to != ToFile {
		return nil, notNow(named(f.Label) + "不是檔案")
	}
	return f, nil
}

func fileID(v string) string {
	sum := sha256.Sum256([]byte(v))
	return hex.EncodeToString(sum[:8])
}

func isImage(v string) bool { return strings.HasPrefix(v, "\xff\xd8\xff") }

func aboutFile(v string) string {
	size := fmt.Sprintf("%d bytes", len(v))
	if len(v) >= 10_000 {
		size = fmt.Sprintf("%d KB", len(v)>>10)
	}
	if c, err := x509.ParseCertificate([]byte(v)); err == nil {
		return "憑證 " + c.Subject.String() + "，" + c.NotAfter.Format("2006-01-02") + " 到期"
	}
	if isImage(v) {
		if c, err := jpeg.DecodeConfig(strings.NewReader(v)); err == nil {
			return fmt.Sprintf("%d×%d，%s", c.Width, c.Height, size)
		}
	}
	return size
}

// AddFile 放一個檔案進去。照片只留一張，新的會換掉舊的，其他的會多一個。
func (d *Desk) AddFile(entry, key string, data []byte) (*Plan, error) {
	return d.changeFile(entry, key, func(f *fields.Field, now []string) ([]string, error) {
		v, err := cleanFile(f, data)
		if err != nil {
			return nil, badInput("file", err.Error())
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
			return nil, notNow("這個檔案已經不在了")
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
			return nil, notNow("和現在的一樣")
		}
		c := &changing{sheet: x, now: map[string][]string{f.Attr(): now}, edited: []*fields.Field{f}}
		var will []string
		for _, v := range minus(before, now) {
			will = append(will, "拿掉"+named(f.Label)+aboutFile(v))
		}
		for _, v := range minus(now, before) {
			will = append(will, named(f.Label)+"放上 "+aboutFile(v))
		}
		if err := c.complete(); err != nil {
			return nil, err
		}
		plan := x.plan()
		plan.Will = will
		plan.steps = []step{c.save(strings.Join(will, "；"))}
		return plan, nil
	})
}

// cleanFile 檢查檔案，並換成 LDAP 要的格式：照片是 JPEG，憑證是 DER。
func cleanFile(f *fields.Field, data []byte) (string, error) {
	switch {
	case len(data) == 0:
		return "", errors.New("先選一個檔案")
	case bytes.Contains(data, []byte("PRIVATE KEY")):
		return "", errors.New("這個檔案裡有私鑰，不能放進 LDAP。請換成只有憑證的檔案")
	case f.Kind == fields.Picture && bytes.HasPrefix(data, []byte("\x89PNG")):
		size, err := png.DecodeConfig(bytes.NewReader(data))
		if err == nil && size.Width*size.Height > 25_000_000 { // 檔案很小，打開來也可能吃掉全部的記憶體
			return "", errors.New("這張圖太大了，先縮小再放")
		}
		img, err := png.Decode(bytes.NewReader(data))
		var out bytes.Buffer
		if err == nil {
			err = jpeg.Encode(&out, img, nil)
		}
		if err != nil {
			return "", errors.New("這張 PNG 打不開，換一張")
		}
		data = out.Bytes()
	case f.Kind == fields.Picture:
		if _, err := jpeg.DecodeConfig(bytes.NewReader(data)); err != nil {
			return "", errors.New("照片要是 JPEG 或 PNG 檔")
		}
	case strings.HasPrefix(strings.ToLower(f.Attr()), "usercertificate"):
		if p, _ := pem.Decode(data); p != nil {
			data = p.Bytes
		}
		if _, err := x509.ParseCertificate(data); err != nil {
			return "", errors.New("這不是憑證檔。要 .pem、.crt 或 .der")
		}
	}
	if len(data) > maxFile {
		return "", fmt.Errorf("檔案太大了，最多 %d KB", maxFile>>10)
	}
	return string(data), nil
}
