// Package collect 跟著 slapd 的 log 讀，把登入紀錄存進資料庫。規則在 SPEC.md 第 8.3 節。
// 不連 LDAP，也不需要網路。
package collect

import (
	"bufio"
	"bytes"
	"cmp"
	"context"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"ldapdesk/internal/config"
	"ldapdesk/internal/lang"
	"ldapdesk/internal/loginlog"
	"ldapdesk/internal/store"
)

const (
	batchLines = 5000    // 讀這麼多行存一次
	maxLine    = 1 << 20 // 超過這麼長的一行不是 slapd 寫的，跳過
	backups    = 14      // 備份留幾份
	tailSize   = 256     // 讀到的位置前面記住幾個位元組，一行的時間和連線編號都在裡面
)

var (
	errRewritten = lang.Err("log 檔已清空重寫", "The log file was truncated and rewritten") // 已經不是上次讀的內容，例如 logrotate 的 copytruncate
	errMoving    = lang.Err("log 正在換檔", "The log is being rotated")                   // 剛剛列出來的檔案改名了，等一下重新列一次就好
)

func unread(err error) error {
	if errors.Is(err, fs.ErrNotExist) {
		return errMoving
	}
	return lang.Err("無法讀取 log：%s", "Can't read the log: %s", err)
}

// Collector 記得讀到哪裡。
type Collector struct {
	cfg    *config.Config
	store  *store.Store
	now    func() time.Time
	report func(string)
	lock   *os.File

	parser *loginlog.Parser
	file   *os.File
	pos    store.Position
	saved  store.Position  // 已經存進資料庫的，只看 Inode 和 Offset
	tail   []byte          // 讀到的位置前面那幾個位元組，再讀的時候要一樣
	skip   time.Time       // 不是零值的話，這個時間以前的行都讀過了
	batch  *loginlog.Batch // 還沒存成功的。存進去之前不能往下讀，不然會漏

	said   string    // 上次說過的問題，同樣的不要每秒說一次
	tidied time.Time // 上次整理是什麼時候
}

// New 從資料庫找出上次讀到哪裡。report 是有問題的時候要寫到哪裡。
func New(c *config.Config, s *store.Store, now func() time.Time, report func(string)) (*Collector, error) {
	lock, err := lockFile(filepath.Join(c.DataDir, "collect.lock"))
	if err != nil {
		return nil, err
	}
	k := &Collector{cfg: c, store: s, now: now, report: report, lock: lock, parser: loginlog.NewParser(c)}
	pos, ok, err := s.Position()
	if err == nil && ok {
		k.pos, k.saved = pos, pos
		err = k.parser.UnmarshalJSON(pos.Parser)
	}
	if err != nil {
		k.Close()
		return nil, err
	}
	return k, nil
}

// lockFile 確定同一時間只有一個在跑。兩個一起跑的話，事件的編號會撞在一起，兩個都存不進去。
func lockFile(path string) (*os.File, error) {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, err
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		_ = f.Close()
		if errors.Is(err, syscall.EWOULDBLOCK) {
			return nil, lang.Err("另一個 collect 正在執行", "Another collect is already running")
		}
		return nil, lang.Err("無法鎖定檔案（%s）：%s", "Can't lock the file (%s): %s", path, err)
	}
	return f, nil
}

func (k *Collector) Close() {
	k.closeLog()
	_ = syscall.Flock(int(k.lock.Fd()), syscall.LOCK_UN) // 只關檔案的話，別的程式還拿著複本就放不掉
	_ = k.lock.Close()
}

func (k *Collector) closeLog() {
	if k.file != nil {
		_ = k.file.Close()
		k.file = nil
	}
}

// Run 每秒看一次有沒有新的行，直到 ctx 結束。log 暫時讀不到、資料庫暫時寫不進去都不會停，等一下再試。
func (k *Collector) Run(ctx context.Context) {
	tick := time.NewTicker(time.Second)
	defer tick.Stop()
	for {
		k.say(k.CatchUp(ctx))
		if now := k.now(); now.Sub(k.tidied).Abs() >= time.Hour {
			k.tidied = now
			if err := k.tidy(now.In(k.cfg.Location())); err != nil {
				k.report(lang.Default.T("%s。1 小時後重試", "%s. Trying again in 1 hour", err))
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
	}
}

func (k *Collector) say(err error) {
	text := ""
	if err != nil && !errors.Is(err, context.Canceled) {
		text = err.Error()
	}
	if text != "" && text != k.said {
		k.report(lang.Default.T("%s。將持續重試", "%s. Retrying until it works", err))
	} else if text == "" && k.said != "" {
		k.report(lang.Default.T("已恢復讀取 log", "Reading the log again"))
	}
	k.said = text
}

// tidy 刪掉太舊的，再備份。備份一天只會做一份。
func (k *Collector) tidy(now time.Time) error {
	if err := k.forget(store.StrangersGone(now)); err != nil {
		return err
	}
	if _, err := k.store.Prune(now, k.cfg.Logins.KeepDays); err != nil {
		return err
	}
	return k.store.Backup(filepath.Join(k.cfg.DataDir, "backup"), now, backups)
}

// forget 忘掉狀態裡記著的陌生名字。沒有新的 log 也要存，不然舊的一直在資料庫裡。
func (k *Collector) forget(before time.Time) error {
	known, err := k.store.KnownNames()
	if err != nil {
		return err
	}
	k.parser.Forget(before, known)
	k.saved = store.Position{}
	return k.save()
}

// CatchUp 把現在有的都讀完、存好。
func (k *Collector) CatchUp(ctx context.Context) error {
	for ctx.Err() == nil {
		more, err := k.step()
		if err == errRewritten {
			more, err = true, k.rewritten()
		}
		if err == errMoving {
			return nil
		}
		if err != nil || !more {
			return err
		}
	}
	return ctx.Err()
}

// step 讀一批、存好。more 是 true 代表後面可能還有。
func (k *Collector) step() (more bool, err error) {
	if err := k.save(); err != nil {
		return false, err
	}
	if k.file == nil {
		if err := k.open(); err != nil || k.file == nil { // 沒有錯誤也沒打開，是剛好在換檔，等一下再看
			return false, err
		}
	}
	if more, err := k.read(); err != nil || more {
		return more, err
	}
	if err := k.save(); err != nil {
		return false, err
	}
	return k.next()
}

// logFile 是一個現在有的 log 檔。
type logFile struct {
	path  string
	inode uint64
	age   int // 0 是現在在寫的，數字越大越舊
}

// files 列出現在有的 log 檔，舊的在前。換檔的時候 slapd.log 會改名成 slapd.log.01，本來的 .01 變成 .02。
// 列到一半剛好換檔的話會少掉一個，那個檔案就整個漏掉了，所以要連續兩次都一樣才算數。
func (k *Collector) files() ([]logFile, error) {
	last, err := k.list()
	for err == nil {
		var again []logFile
		if again, err = k.list(); slices.Equal(last, again) {
			break
		}
		last = again
	}
	return last, err
}

func (k *Collector) list() ([]logFile, error) {
	dir, name := filepath.Split(k.cfg.Logins.File)
	list, err := os.ReadDir(cmp.Or(dir, "."))
	if err != nil {
		return nil, lang.Err("無法讀取 log 的資料夾：%s", "Can't read the log folder: %s", err)
	}
	var out []logFile
	for _, e := range list {
		age := 0
		if e.Name() != name {
			rest, ok := strings.CutPrefix(e.Name(), name+".")
			if age, err = strconv.Atoi(rest); !ok || err != nil || age < 1 {
				continue
			}
		}
		f := logFile{path: filepath.Join(dir, e.Name()), age: age}
		info, err := os.Stat(f.path)
		if errors.Is(err, fs.ErrNotExist) { // 剛好在換檔
			continue
		}
		if err != nil {
			return nil, lang.Err("無法讀取 log：%s", "Can't read the log: %s", err)
		}
		if info.Mode().IsRegular() {
			f.inode = inode(info)
			out = append(out, f)
		}
	}
	slices.SortFunc(out, func(a, b logFile) int { return b.age - a.age })
	return out, nil
}

func inode(i fs.FileInfo) uint64 { return i.Sys().(*syscall.Stat_t).Ino }

// open 是剛啟動的時候，找出要從哪個檔案的哪裡讀。
func (k *Collector) open() error {
	list, err := k.files()
	if err != nil {
		return err
	}
	if len(list) == 0 {
		return lang.Err("log 檔尚未建立：%s", "Log file doesn't exist yet: %s", k.cfg.Logins.File)
	}
	if k.pos.Inode == 0 {
		return k.use(list[0], 0)
	}
	f, ok, err := k.find(list)
	if err != nil {
		return err
	}
	if !ok {
		return k.lost(list)
	}
	return k.use(f, k.pos.Offset)
}

// find 找上次讀到的位置在哪個檔案。inode 都不是的話看內容，一樣的是複本：copytruncate 留下來的，或整個資料夾搬過。
// 新的先看，從舊的複本接著讀的話，後面的會再讀一次。
func (k *Collector) find(list []logFile) (found logFile, ok bool, err error) {
	if k.pos.Offset == 0 && !k.pos.LastLine.IsZero() { // 上一個讀完了，這一個還沒開始，看內容看不出中間是不是又換過檔
		return logFile{}, false, nil
	}
	for _, same := range []bool{true, false} {
		for _, f := range slices.Backward(list) {
			if same != (f.inode == k.pos.Inode) || !same && k.pos.LastLine.IsZero() {
				continue
			}
			if ok, err := k.sameFile(f.path); err != nil {
				if !same && errors.Is(err, fs.ErrPermission) { // 別人留下的複本，讀不到就當作不是，不能因為它整個停下來
					continue
				}
				return f, false, unread(err)
			} else if ok {
				return f, true, nil
			}
		}
	}
	return logFile{}, false, nil
}

// lost 是哪個檔案都對不上了，例如從備份放回來的少了前面幾天。上次最後那一行還找得到就從它後面開始，
// 找不到的話從最舊的開始，跳過讀過的時間。時間不是每一行都照順序，所以先找那一行。
func (k *Collector) lost(list []logFile) error {
	for _, f := range slices.Backward(list) {
		end, err := endOf(f.path, k.pos.LastLine)
		if errors.Is(err, fs.ErrPermission) && f.inode != list[len(list)-1].inode { // 現在在寫的那一個讀不到才是問題
			list = slices.DeleteFunc(slices.Clone(list), func(x logFile) bool { return x.inode == f.inode })
			continue
		}
		if err != nil {
			return unread(err)
		}
		if end > 0 {
			return k.use(f, end)
		}
	}
	k.skip = k.pos.LastLine
	return k.use(list[0], 0)
}

// endOf 是檔案裡時間剛好是 at 的最後一行，結尾在哪裡。沒有是 0。
func endOf(path string, at time.Time) (end int64, err error) {
	f, err := os.Open(path)
	if err != nil || at.IsZero() {
		return 0, err
	}
	defer f.Close()
	r := bufio.NewReaderSize(f, 1<<16)
	hit, start := false, true // start 是現在這一段從一行的開頭開始
	for pos := int64(0); ; {
		part, err := r.ReadSlice('\n')
		pos += int64(len(part))
		if start {
			t, ok := lineTime(part)
			hit = ok && t.Equal(at)
		}
		if start = err == nil; start && hit {
			end = pos
		}
		switch {
		case errors.Is(err, io.EOF):
			return end, nil
		case err != nil && !errors.Is(err, bufio.ErrBufferFull):
			return 0, err
		}
	}
}

// rewritten 是正在讀的檔案清空過、重新寫了。清空之前還沒讀到的在複本裡，所以先接著讀複本，讀完 next 會換回來從頭讀。
// 找不到複本的話就從頭讀這個，除非重寫的時候把讀過的也留著。
func (k *Collector) rewritten() error {
	list, err := k.files()
	if err != nil {
		return err
	}
	f, ok, err := k.find(list)
	if err != nil {
		return err
	}
	if ok {
		return k.use(f, k.pos.Offset)
	}
	at := slices.IndexFunc(list, func(f logFile) bool { return f.inode == k.pos.Inode })
	if at < 0 { // 剛好又換了檔，重新找
		k.closeLog()
		return nil
	}
	end, err := endOf(list[at].path, k.pos.LastLine)
	if err != nil {
		return unread(err)
	}
	return k.use(list[at], end)
}

// sameFile 確認這個檔案真的是上次讀的那一個。檔案刪掉之後，新的檔案可能拿到一樣的 inode，
// 所以要看上次讀到的位置前面那一行，時間對不對得上。
func (k *Collector) sameFile(path string) (bool, error) {
	if k.pos.Offset == 0 {
		return true, nil
	}
	f, err := os.Open(path)
	if err != nil {
		return false, err
	}
	defer f.Close()
	start := max(0, k.pos.Offset-maxLine)
	b := make([]byte, k.pos.Offset-start)
	if _, err := f.ReadAt(b, start); errors.Is(err, io.EOF) { // 比上次讀到的位置還短
		return false, nil
	} else if err != nil {
		return false, err
	}
	b, ok := bytes.CutSuffix(b, []byte("\n"))
	if !ok {
		return false, nil
	}
	for ok {
		i := bytes.LastIndexByte(b, '\n')
		if at, good := lineTime(b[i+1:]); good {
			return at.Equal(k.pos.LastLine), nil
		}
		if ok = i >= 0; ok {
			b = b[:i]
		}
	}
	return k.pos.LastLine.IsZero(), nil
}

// use 換成讀這個檔案。列出來之後又換檔的話，同一個檔名已經是別的檔案了，這時候不動，等一下重新列一次。
func (k *Collector) use(f logFile, offset int64) error {
	file, err := os.Open(f.path)
	if err != nil {
		return unread(err)
	}
	info, err := file.Stat()
	if err != nil || inode(info) != f.inode {
		_ = file.Close()
		return err
	}
	tail := make([]byte, min(offset, tailSize))
	if _, err := file.ReadAt(tail, offset-int64(len(tail))); err != nil {
		_ = file.Close()
		if errors.Is(err, io.EOF) { // 剛剛才清空
			return nil
		}
		return unread(err)
	}
	k.closeLog()
	k.file, k.pos.Inode, k.pos.Offset, k.tail = file, f.inode, offset, tail
	return nil
}

// next 在現在的檔案讀到底之後，看是不是已經換檔了，是的話換到下一個。
func (k *Collector) next() (moved bool, err error) {
	list, err := k.files()
	if err != nil {
		return false, err
	}
	if len(list) == 0 {
		return false, nil
	}
	at := slices.IndexFunc(list, func(f logFile) bool { return f.inode == k.pos.Inode })
	var to *logFile
	if at >= 0 {
		if to, err = filled(list[at+1:]); err != nil || to == nil {
			return false, err
		}
	}
	// 上次讀到底和換檔之間可能又寫了幾行。新的檔案出現之後舊的就不會再變了，所以現在再讀一次就是全部
	for more := true; more; {
		if more, err = k.read(); err == nil {
			err = k.save()
		}
		if err != nil {
			return false, err
		}
	}
	if to == nil {
		return true, k.lost(list)
	}
	// 剛讀完的可能是下一個的複本，那就從一樣的地方接下去，不能從頭再讀一次
	same, err := k.sameFile(to.path)
	if err != nil {
		return false, unread(err)
	}
	if same && !k.pos.LastLine.IsZero() {
		return true, k.use(*to, k.pos.Offset)
	}
	return true, k.use(*to, 0)
}

// filled 是第一個有內容的檔案。都還是空的就回傳 nil，先停在舊的，換過去的話位置是 0，之後又換了檔也看不出來。
func filled(list []logFile) (*logFile, error) {
	for i := range list {
		info, err := os.Stat(list[i].path)
		if err != nil {
			return nil, unread(err)
		}
		if info.Size() > 0 {
			return &list[i], nil
		}
	}
	return nil, nil
}

// read 讀一批完整的行給 parser。還沒寫完的最後一行留到下次。more 是 true 代表後面還有。
// 先看位置前面的還是不是上次讀到的。只看檔案大小的話，清空之後又寫得比上次長就看不出來，會從中間開始讀。
func (k *Collector) read() (more bool, err error) {
	if _, err := k.file.Seek(k.pos.Offset-int64(len(k.tail)), io.SeekStart); err != nil {
		return false, lang.Err("無法讀取 log：%s", "Can't read the log: %s", err)
	}
	r := bufio.NewReaderSize(k.file, 1<<16)
	before := make([]byte, len(k.tail))
	switch _, err := io.ReadFull(r, before); {
	case errors.Is(err, io.EOF), errors.Is(err, io.ErrUnexpectedEOF), err == nil && !bytes.Equal(before, k.tail):
		return false, errRewritten
	case err != nil:
		return false, lang.Err("無法讀取 log：%s", "Can't read the log: %s", err)
	}
	var long []byte // 一行超過緩衝區的時候接在這裡
	size := int64(0)
	for n := 0; n < batchLines; {
		part, err := r.ReadSlice('\n')
		size += int64(len(part))
		last := part
		whole := err == nil
		if errors.Is(err, io.EOF) {
			return false, nil
		}
		if !whole && !errors.Is(err, bufio.ErrBufferFull) {
			return false, lang.Err("無法讀取 log：%s", "Can't read the log: %s", err)
		}
		if !whole || len(long) > 0 {
			if size <= maxLine {
				long = append(long, part...)
			}
			part = long
		}
		if !whole {
			continue
		}
		if size <= maxLine {
			k.feed(bytes.TrimRight(part, "\r\n"))
			last = part
		} else {
			k.tail = nil // 中間的沒有留著，接不起來
		}
		k.tail = append(k.tail, last[max(0, len(last)-tailSize):]...)
		k.tail = slices.Delete(k.tail, 0, max(0, len(k.tail)-tailSize))
		k.pos.Offset += size
		size, long = 0, long[:0]
		n++
	}
	return true, nil
}

func (k *Collector) feed(line []byte) {
	at, ok := lineTime(line)
	if !k.skip.IsZero() {
		if !ok || !at.After(k.skip) {
			return
		}
		k.skip = time.Time{}
	}
	if ok {
		k.pos.LastLine = at
	}
	k.parser.Line(string(line))
}

// lineTime 是一行最前面的時間。
func lineTime(line []byte) (time.Time, bool) {
	stamp, _, ok := bytes.Cut(line[:min(len(line), 64)], []byte(" "))
	if !ok {
		return time.Time{}, false
	}
	return loginlog.Stamp(string(stamp))
}

// save 把新的事件、讀到哪裡、parser 的狀態一起存。失敗的話留著下次再存。
func (k *Collector) save() error {
	if k.batch == nil {
		b := k.parser.Take()
		k.batch = &b
	}
	if k.batch.Empty() && k.pos.Inode == k.saved.Inode && k.pos.Offset == k.saved.Offset {
		k.batch = nil
		return nil
	}
	state, err := k.parser.MarshalJSON()
	if err != nil {
		return err
	}
	k.pos.Parser = state
	if err := k.store.Save(*k.batch, k.pos); err != nil {
		return err
	}
	k.saved, k.batch = k.pos, nil
	return nil
}
