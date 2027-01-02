// A part of our restic, see default.nix. With it a save knows a big file under its new name.
package archiver

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"

	"github.com/restic/restic/internal/data"
	"github.com/restic/restic/internal/fs"
	"github.com/restic/restic/internal/repository/index"
	"github.com/restic/restic/internal/restic"
	"github.com/restic/restic/internal/walker"
	"golang.org/x/sys/unix"
)

var online map[string]*data.Node // the big files by inode number, which stays with a new name

// The list is written just before the login, by screen.sh. In it stand the tag of the save that was
// brought, then of each big file its date, size and name, and its number. What the first save finds
// with it is kept, so it does not matter when somebody else deletes that save.
func (arch *Archiver) loadOnline(ctx context.Context) {
	online = map[string]*data.Node{}
	// Each piece counts as soon as it was sent, so a save that is cut off does not begin from nothing.
	// Only here: when moving pieces is cut off, "prune" keeps both copies of all that counts.
	index.Full = func(*index.Index) bool { return true }
	list := os.Getenv("RESTIC_ONLINE")
	if found, err := os.ReadFile(list + ".found"); err == nil && json.Unmarshal(found, &online) == nil {
		return
	}
	text, _ := os.ReadFile(list)
	words, number := strings.Split(string(text), "\x00"), map[string]string{}
	for i := 2; i < len(words); i += 2 {
		number[words[i-1]] = words[i]
	}
	that, repo := data.SnapshotFilter{Tags: data.TagLists{{words[0]}}}, arch.Repo.(restic.Repository)
	if sn, _, err := that.FindLatest(ctx, repo, repo, "latest"); err == nil && len(number) > 0 {
		_ = walker.Walk(ctx, repo, *sn.Tree, walker.WalkVisitor{ProcessNode: func(_ restic.ID, path string, n *data.Node, err error) error {
			if n != nil { // the others get the number ""
				online[number[fmt.Sprintf("%d.%09d0 %d %s", n.ModTime.Unix(), n.ModTime.Nanosecond(), n.Size, path[1:])]] = n
			}
			return err
		}})
		found, _ := json.Marshal(online)
		_ = os.WriteFile(list+".found", found, 0o600)
	}
}

// known gives the entry with the contents of this file, or nil when they have to be read. What lies in
// memory is always read. Its date says nothing: a locked box keeps it, and a program that writes
// through memory (mmap) changes no date here.
//
// As long as the contents of a big file never came into memory they are the old ones, whatever its
// name, date and rights are now. Opening it leads to "restic mount" then, which gives an odd number
// of blocks. In memory it is a multiple of 8. When that program is dead or offline or its save is
// gone, opening fails in a way that a file in memory never does.
func (arch *Archiver) known(ctx context.Context, name string, fi *fs.ExtendedFileInfo, previous *data.Node) *data.Node {
	if online == nil {
		arch.loadOnline(ctx)
	}
	// from here on it is the same file. When this fails, Stat below fails too
	file, _ := os.OpenFile(name, unix.O_PATH|unix.O_NOFOLLOW, 0)
	defer file.Close()
	contents, err := os.Open(fmt.Sprintf("/proc/self/fd/%d", file.Fd()))
	contents.Close()
	info, failed := file.Stat()
	if failed != nil || fs.ExtendedStat(info).Inode != fi.Inode || fs.ExtendedStat(info).Blocks%2 == 0 &&
		!errors.Is(err, unix.ENOTCONN) && !errors.Is(err, unix.EIO) && !errors.Is(err, unix.ENOENT) {
		return nil
	}
	if old := online[fmt.Sprint(fi.Inode)]; old != nil && arch.allBlobsPresent(old) {
		return old
	}
	if !fileChanged(fi, previous, 0) && arch.allBlobsPresent(previous) { // from an earlier save of this session
		return previous
	}
	return nil
}

var lost atomic.Bool

// Lost says if something that is still there could not be read. Then there must be no save, because the
// next session would miss it. save.sh looks for its name behind LOST. It also tells what the person may
// not read, and the dead folder of another computer does not belong to the home.
func Lost(item string, err error) bool {
	var number unix.Errno
	item, _ = filepath.Abs(item)
	_, gone := os.Lstat(item)
	mounts, _ := os.ReadFile("/proc/self/mountinfo")
	if errors.As(err, &number) && !errors.Is(err, os.ErrPermission) && !errors.Is(gone, os.ErrNotExist) &&
		!strings.Contains(string(mounts), " "+strings.ReplaceAll(item, " ", `\040`)+" ") {
		fmt.Fprintln(os.Stderr, "LOST", item)
		lost.Store(os.Getenv("RESTIC_REST") == "")
	}
	return lost.Load()
}
