package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"syscall"

	"github.com/xar2003/xingzhou-connect/engine/internal/gateway"
)

func absent(path string) bool { _, e := os.Lstat(path); return errors.Is(e, fs.ErrNotExist) }
func ownedDir(path string, perm fs.FileMode) bool {
	f, e := os.Lstat(path)
	return e == nil && f.IsDir() && f.Sys().(*syscall.Stat_t).Uid == 0 && f.Mode().Perm()&0022 == 0 && (perm == 0 || f.Mode().Perm() == perm)
}
func regular(f fs.FileInfo, mode fs.FileMode, limit int64) bool {
	stat := f.Sys().(*syscall.Stat_t)
	return f.Mode().IsRegular() && f.Mode().Perm() == mode && f.Mode()&(fs.ModeSetuid|fs.ModeSetgid|fs.ModeSticky) == 0 &&
		stat.Uid == 0 && stat.Nlink == 1 && f.Size() > 0 && f.Size() <= limit
}
func trustedFile(path string, mode fs.FileMode, limit int64, expected string) ([]byte, error) {
	st, e := os.Lstat(path)
	if e != nil || !regular(st, mode, limit) {
		return nil, unsafeState
	}
	file, e := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if e != nil {
		return nil, unsafeState
	}
	defer file.Close()
	actual, e := file.Stat()
	if e != nil || !os.SameFile(st, actual) || !regular(actual, mode, limit) {
		return nil, unsafeState
	}
	body, e := io.ReadAll(io.LimitReader(file, limit+1))
	if e != nil || int64(len(body)) != st.Size() || expected != "" && digest(body) != expected {
		clear(body)
		return nil, unsafeState
	}
	return body, nil
}
func lockManager() (func(), error) {
	const path = "/run/xingzhou-connect.lock"
	f, e := os.OpenFile(path, os.O_CREATE|os.O_RDWR|syscall.O_NOFOLLOW, 0600)
	if e != nil {
		return nil, unsafeState
	}
	if syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB) != nil {
		f.Close()
		return nil, errors.New("BUSY: management operation in progress")
	}
	a, e := f.Stat()
	b, err := os.Lstat(path)
	if e != nil || err != nil || !os.SameFile(a, b) || !a.Mode().IsRegular() || a.Mode().Perm() != 0600 || a.Sys().(*syscall.Stat_t).Uid != 0 || a.Sys().(*syscall.Stat_t).Nlink != 1 {
		f.Close()
		return nil, unsafeState
	}
	return func() {
		if curr, e := os.Lstat(path); e == nil && os.SameFile(curr, a) {
			_ = os.Remove(path)
		}
		_ = f.Close()
	}, nil
}
func syncDir(dir string) error {
	f, e := os.Open(dir)
	if e != nil {
		return e
	}
	defer f.Close()
	return f.Sync()
}
func encode(value any) ([]byte, error) { return json.Marshal(value) }
func installerImage() (image, *os.File, error) {
	f, err := os.Open("/proc/self/exe")
	if err != nil {
		return image{}, nil, err
	}
	h := sha256.New()
	n, e := io.Copy(h, io.LimitReader(f, 64<<20+1))
	if e != nil || n < 1<<20 || n > 64<<20 || !releaseRE.MatchString(release) {
		f.Close()
		return image{}, nil, unsafeState
	}
	if _, err = f.Seek(0, io.SeekStart); err != nil {
		f.Close()
		return image{}, nil, err
	}
	return image{release, hex.EncodeToString(h.Sum(nil))}, f, nil
}
func confirmImage(i image) error {
	if !i.valid() {
		return unsafeState
	}
	f, err := os.OpenFile(i.path(), os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return unsafeState
	}
	defer f.Close()
	st, e := f.Stat()
	if e != nil || !regular(st, 0755, 64<<20) {
		return unsafeState
	}
	h := sha256.New()
	n, e := io.Copy(h, io.LimitReader(f, 64<<20+1))
	if e != nil || n != st.Size() || hex.EncodeToString(h.Sum(nil)) != i.SHA256 {
		return unsafeState
	}
	return nil
}
func exact(dir string, names map[string]bool) bool {
	entries, e := os.ReadDir(dir)
	if e != nil || len(entries) != len(names) {
		return false
	}
	for _, file := range entries {
		if !names[file.Name()] {
			return false
		}
	}
	return true
}
func bootOwned() bool {
	link, e := os.Readlink(bootLink)
	return e == nil && link == unitPath
}
func readDeployment() (registry, gateway.Config, error) {
	var c gateway.Config
	fail := func() (registry, gateway.Config, error) { return registry{}, gateway.Config{}, unsafeState }
	if !ownedDir(configDir, 0700) || !ownedDir(imagesDir, 0755) || !absent(unitPath+".d") || !absent(bootLink) && !bootOwned() {
		return fail()
	}
	raw, e := trustedFile(registryPath, 0600, 8192, "")
	if e != nil {
		return fail()
	}
	m, e := parseRegistry(raw)
	if e != nil {
		return fail()
	}
	cfgFiles := map[string]bool{"service.json": true, "managed.json": true}
	if m.ClientHash != "" {
		cfgFiles["client.pending"] = true
		v, e := trustedFile(pendingClient, 0600, 8192, m.ClientHash)
		if e != nil {
			return fail()
		}
		clear(v)
	}
	if !exact(configDir, cfgFiles) {
		return fail()
	}
	data, err := trustedFile(serviceConfig, 0600, 8192, m.ConfigHash)
	if err != nil {
		return fail()
	}
	defer clear(data)
	if json.Unmarshal(data, &c) != nil || c.Check() != nil {
		return fail()
	}
	unitBody, err := trustedFile(unitPath, 0644, 16384, "")
	if err != nil || !m.acceptsUnitHash(digest(unitBody)) {
		return fail()
	}
	bins := map[string]bool{"xz-server": true}
	for name, i := range m.images() {
		if confirmImage(i) != nil {
			return fail()
		}
		bins[name] = true
	}
	if !exact(imagesDir, bins) {
		return fail()
	}
	name, e := os.Readlink(serviceBin)
	if e != nil || name != m.Current.filename() && (m.Pending == nil || name != m.Pending.filename()) {
		return fail()
	}
	u, err := getUnit()
	if err != nil || (m.Pending == nil && !unitOwned(u)) || (m.Pending != nil && !unitOwnedPending(u)) {
		return fail()
	}
	return m, c, nil
}
func writeUnitFile(unitHash string) error {
	body, ok := knownUnitBody(unitHash)
	if !ok {
		return unsafeState
	}
	dir := filepath.Dir(unitPath)
	tmp := filepath.Join(dir, ".next-"+serviceName+"-"+newID())
	t := new(staged)
	defer t.rollback()
	if err := t.put(tmp, bytes.NewReader([]byte(body)), 0644); err != nil {
		return err
	}
	if err := os.Rename(tmp, unitPath); err != nil {
		return err
	}
	if err := syncDir(dir); err != nil {
		return err
	}
	if _, err := trustedFile(unitPath, 0644, 16384, unitHash); err != nil {
		return err
	}
	if _, err := ctl("daemon-reload"); err != nil {
		return err
	}
	return nil
}
func saveRegistry(m registry) error {
	data, err := encode(m)
	if err != nil {
		return err
	}
	if _, err = parseRegistry(data); err != nil {
		return err
	}
	tmp := filepath.Join(configDir, ".next-"+newID())
	t := new(staged)
	defer t.rollback()
	if err = t.put(tmp, bytes.NewReader(data), 0600); err != nil {
		return err
	}
	if err = os.Rename(tmp, registryPath); err != nil {
		return err
	}
	return syncDir(configDir)
}
func selectImage(i image) error {
	if err := confirmImage(i); err != nil {
		return err
	}
	temp := filepath.Join(imagesDir, ".next-"+newID())
	if err := os.Symlink(i.filename(), temp); err != nil {
		return err
	}
	if err := os.Rename(temp, serviceBin); err != nil {
		_ = os.Remove(temp)
		return err
	}
	return syncDir(imagesDir)
}
func finishClaim(m registry) error {
	// Only the delivery copy is removed. The server pairing does not change.
	old := m
	m.ClientHash = ""
	if e := saveRegistry(m); e != nil {
		return recovery
	}
	if e := os.Remove(pendingClient); e != nil {
		_ = saveRegistry(old)
		return recovery
	}
	if syncDir(configDir) != nil {
		return recovery
	}
	return nil
}
