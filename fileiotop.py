#!/usr/bin/python3
#
# fileiotop  Block I/O (submit_bio) attributed to files.
#            For Linux, uses BCC, eBPF.
#
# Unlike filetop (which counts read()/write() calls at the VFS layer, including
# page cache hits), this counts I/O actually submitted to block devices:
#
#  - Buffered reads and writeback: the file is found from the first page in
#    the bio (page->mapping->host), so writeback done by kworker/flusher
#    threads is still charged to the right file.
#  - Direct I/O: the pages belong to the user buffer, so the file is
#    remembered for the duration of __iomap_dio_rw() (ext4, xfs, btrfs, ...).
#  - Filesystem metadata (journal, bitmaps, inode tables) goes through the
#    block device's own page cache and is reported as "[metadata <dev>]".
#
# USAGE: fileiotop.py [-h] [-C] [-c] [-r MAXROWS] [-s SORT] [interval] [count]

from bcc import BPF
from time import sleep, strftime
import argparse
import os
import re
from subprocess import call

examples = """examples:
    ./fileiotop            # block I/O by file, 1 second refresh
    ./fileiotop -c 5       # cumulative totals, refreshed every 5 seconds
    ./fileiotop -C -s wbytes 5 10   # top writers, 5s summaries, 10 times
"""
parser = argparse.ArgumentParser(
    description="Block device I/O by file",
    formatter_class=argparse.RawDescriptionHelpFormatter,
    epilog=examples)
parser.add_argument("-C", "--noclear", action="store_true",
    help="don't clear the screen")
parser.add_argument("-c", "--cumulative", action="store_true",
    help="don't reset counts between intervals")
parser.add_argument("-r", "--maxrows", type=int, default=20,
    help="maximum rows to print, default 20")
parser.add_argument("-s", "--sort", default="bytes",
    choices=["bytes", "rbytes", "wbytes", "reads", "writes"],
    help="sort column, default bytes (read + written)")
parser.add_argument("interval", nargs="?", type=int, default=1,
    help="output interval, in seconds")
parser.add_argument("count", nargs="?", type=int, default=99999999,
    help="number of outputs")
parser.add_argument("--ebpf", action="store_true",
    help=argparse.SUPPRESS)
args = parser.parse_args()

bpf_text = r"""
#include <uapi/linux/ptrace.h>
#include <uapi/linux/magic.h>
#include <linux/blk_types.h>
#include <linux/blkdev.h>
#include <linux/fs.h>
#include <linux/dcache.h>
#include <linux/mm_types.h>

#define MAX_DEPTH 16
#define NAME_LEN 48

// Zeroed with memset: identical files must produce byte-identical keys.
// i_generation distinguishes files that reuse a freed inode number.
struct key_t {
    u64 ino;
    u32 dev;        // kernel dev_t: sb->s_dev, or bdev->bd_dev for metadata
    u32 gen;
    u32 meta;
    u32 pad;
};

struct val_t {
    u64 reads;
    u64 writes;
    u64 rbytes;
    u64 wbytes;
};

// Path components relative to the filesystem root, leaf first, each in a
// NAME_LEN slot. Flat u8 array: bcc can't describe 2-D arrays to Python.
struct path_t {
    u64 ts;         // when resolved, to pick up renames
    u32 depth;
    u32 truncated;
    u8 comp[MAX_DEPTH * NAME_LEN];
};

BPF_HASH(counts, struct key_t, struct val_t, 131072);
BPF_HASH(paths, struct key_t, struct path_t, 32768);    // ~25 MB
// [0]: I/Os not counted because counts was full, [1]: paths full
BPF_PERCPU_ARRAY(dropped, u64, 2);
BPF_PERCPU_ARRAY(scratch, struct path_t, 1);
BPF_HASH(dio_file, u32, struct file *);

int dio_entry(struct pt_regs *ctx, struct kiocb *iocb)
{
    u32 tid = bpf_get_current_pid_tgid();
    struct file *f = NULL;

    bpf_probe_read_kernel(&f, sizeof(f), &iocb->ki_filp);
    dio_file.update(&tid, &f);
    return 0;
}

int dio_return(struct pt_regs *ctx)
{
    u32 tid = bpf_get_current_pid_tgid();

    dio_file.delete(&tid);
    return 0;
}

int trace_submit_bio(struct pt_regs *ctx, struct bio *bio)
{
    u32 size = 0, opf = 0, op;

    bpf_probe_read_kernel(&size, sizeof(size), &bio->bi_iter.bi_size);
    bpf_probe_read_kernel(&opf, sizeof(opf), &bio->bi_opf);
    op = opf & REQ_OP_MASK;
    if (size == 0 || (op != REQ_OP_READ && op != REQ_OP_WRITE))
        return 0;

    struct inode *inode = NULL;
    struct dentry *de = NULL;
    u32 tid = bpf_get_current_pid_tgid();
    struct file **fp = dio_file.lookup(&tid);

    if (fp && *fp) {
        struct file *f = *fp;

        bpf_probe_read_kernel(&inode, sizeof(inode), &f->f_inode);
        bpf_probe_read_kernel(&de, sizeof(de), &f->f_path.dentry);
    } else {
        unsigned short vcnt = 0;
        struct bio_vec *bv = NULL;
        struct page *page = NULL;
        unsigned long mapping = 0;

        bpf_probe_read_kernel(&vcnt, sizeof(vcnt), &bio->bi_vcnt);
        if (vcnt == 0)
            return 0;
        bpf_probe_read_kernel(&bv, sizeof(bv), &bio->bi_io_vec);
        bpf_probe_read_kernel(&page, sizeof(page), &bv->bv_page);
        bpf_probe_read_kernel(&mapping, sizeof(mapping), &page->mapping);
        // low bits set => anon/movable page, not page cache
        if (mapping == 0 || (mapping & 3))
            return 0;
        bpf_probe_read_kernel(&inode, sizeof(inode),
                              &((struct address_space *)mapping)->host);
    }
    if (!inode)
        return 0;

    struct key_t key;
    struct super_block *sb = NULL;
    unsigned long magic = 0;

    __builtin_memset(&key, 0, sizeof(key));
    bpf_probe_read_kernel(&sb, sizeof(sb), &inode->i_sb);
    bpf_probe_read_kernel(&magic, sizeof(magic), &sb->s_magic);
    if (magic == BDEVFS_MAGIC) {
        struct block_device *bdev = NULL;

        bpf_probe_read_kernel(&bdev, sizeof(bdev), &bio->bi_bdev);
        bpf_probe_read_kernel(&key.dev, sizeof(key.dev), &bdev->bd_dev);
        key.meta = 1;
    } else {
        bpf_probe_read_kernel(&key.ino, sizeof(key.ino), &inode->i_ino);
        bpf_probe_read_kernel(&key.dev, sizeof(key.dev), &sb->s_dev);
        bpf_probe_read_kernel(&key.gen, sizeof(key.gen), &inode->i_generation);
    }

    struct val_t *valp, zero = {};

    valp = counts.lookup_or_try_init(&key, &zero);
    if (!valp) {
        int d = 0;
        dropped.increment(d);
    } else {
        if (op == REQ_OP_WRITE) {
            valp->writes++;
            valp->wbytes += size;
        } else {
            valp->reads++;
            valp->rbytes += size;
        }
    }

    // Resolve the path at most once a second per file, so renames (e.g.
    // write temp file + rename over the original) are picked up.
    if (key.meta)
        return 0;
    u64 now = bpf_ktime_get_ns();
    struct path_t *cached = paths.lookup(&key);
    if (cached && now - cached->ts < 1000000000ULL)
        return 0;

    if (!de) {
        // inode->i_dentry.first is &dentry->d_u.d_alias
        struct hlist_node *first = NULL;

        bpf_probe_read_kernel(&first, sizeof(first), &inode->i_dentry.first);
        if (!first)
            return 0;   // unlinked or internal inode; shown by number
        de = (struct dentry *)((char *)first -
                               offsetof(struct dentry, d_u.d_alias));
    }

    int idx = 0;
    struct path_t *p = scratch.lookup(&idx);
    if (!p)
        return 0;

    struct dentry *parent = NULL;
    const unsigned char *name = NULL;

    p->ts = now;
    p->depth = 0;
    p->truncated = 0;
    #pragma unroll
    for (int i = 0; i < MAX_DEPTH; i++) {
        bpf_probe_read_kernel(&parent, sizeof(parent), &de->d_parent);
        if (parent == de)
            break;      // filesystem root
        bpf_probe_read_kernel(&name, sizeof(name), &de->d_name.name);
        bpf_probe_read_kernel_str(&p->comp[i * NAME_LEN], NAME_LEN, name);
        p->depth = i + 1;
        de = parent;
    }
    if (p->depth == MAX_DEPTH) {
        bpf_probe_read_kernel(&parent, sizeof(parent), &de->d_parent);
        p->truncated = parent != de;
    }
    if (paths.update(&key, p)) {
        int d = 1;
        dropped.increment(d);
    }
    return 0;
}
"""

if args.ebpf:
    print(bpf_text)
    exit()

b = BPF(text=bpf_text)
b.attach_kprobe(event="submit_bio", fn_name="trace_submit_bio")
if BPF.get_kprobe_functions(b"^__iomap_dio_rw$"):
    b.attach_kprobe(event="__iomap_dio_rw", fn_name="dio_entry")
    b.attach_kretprobe(event="__iomap_dio_rw", fn_name="dio_return")
else:
    print("warning: __iomap_dio_rw not found, direct I/O won't be attributed")

counts = b["counts"]
paths = b["paths"]
dropped = b["dropped"]


NAME_LEN = 48    # must match the BPF program


def kdev(dev):
    """Kernel-internal dev_t (MINORBITS = 20) to (major, minor)."""
    return (dev >> 20, dev & 0xfffff)


def unescape(s):
    # mountinfo octal-escapes space, tab, newline and backslash
    return re.sub(r"\\([0-7]{3})", lambda m: chr(int(m.group(1), 8)), s)


def printable(s):
    """Escape characters that could act on the terminal. File names and
    mount points are chosen by unprivileged users but printed to root's
    terminal: control characters (C0, C1 such as \\x9b CSI), and format
    characters such as bidi overrides, are shown as escapes instead."""
    def esc(c):
        o = ord(c)
        if o < 0x100:
            return "\\x%02x" % o
        if o < 0x10000:
            return "\\u%04x" % o
        return "\\U%08x" % o
    return "".join(c if c.isprintable() else esc(c) for c in s)


def read_mounts():
    """(major, minor) -> mount point, preferring mounts of the fs root."""
    mounts = {}
    for line in open("/proc/self/mountinfo"):
        fields = line.split()
        majmin = tuple(int(x) for x in fields[2].split(":"))
        is_root = fields[3] == "/"
        if majmin not in mounts or (is_root and not mounts[majmin][1]):
            mounts[majmin] = (unescape(fields[4]), is_root)
    return {k: v[0] for k, v in mounts.items()}


def blkdev_name(majmin):
    try:
        return os.path.basename(
            os.readlink("/sys/dev/block/%d:%d" % majmin))
    except OSError:
        return "%d:%d" % majmin


def file_name(k, mounts):
    majmin = kdev(k.dev)
    if k.meta:
        return "[metadata %s]" % blkdev_name(majmin)
    try:
        p = paths[paths.Key(ino=k.ino, dev=k.dev, gen=k.gen, meta=0)]
    except KeyError:
        return "[ino %d on %d:%d]" % ((k.ino,) + majmin)
    raw = bytes(p.comp)
    comps = [raw[i * NAME_LEN:(i + 1) * NAME_LEN].split(b"\0", 1)[0]
             .decode("utf-8", "replace") for i in range(p.depth)]
    rel = "/".join(reversed(comps))
    if p.truncated:
        rel = ".../" + rel
    mnt = mounts.get(majmin)
    if mnt is None:
        return "%d:%d:/%s" % (majmin + (rel,))
    return os.path.join(mnt, rel)


def pending_writeback():
    mem = {}
    for line in open("/proc/meminfo"):
        name, val = line.split(":", 1)
        mem[name] = int(val.split()[0])
    return (mem["Dirty"] // 1024, mem["Writeback"] // 1024)


def sort_key(kv):
    v = kv[1]
    if args.sort == "bytes":
        return v.rbytes + v.wbytes
    return getattr(v, args.sort)


print("Tracing block I/O... Output every %d secs. Hit Ctrl-C to end" %
      args.interval)

countdown = args.count
exiting = False
while True:
    try:
        sleep(args.interval)
    except KeyboardInterrupt:
        exiting = True

    if args.noclear:
        print()
    else:
        call("clear")
    with open("/proc/loadavg") as stats:
        print("%-8s loadavg: %s" % (strftime("%H:%M:%S"), stats.read()))
    # Buffered writes only show up here once writeback submits them.
    print("not yet written back: Dirty %d MB, Writeback %d MB" %
          pending_writeback())
    drops = [sum(v) for v in dropped.values()]
    if drops[0] or drops[1]:
        print("WARNING: map full, %d I/Os not counted, %d paths not resolved"
              % tuple(drops))
    print("%-7s %-7s %-10s %-10s %s" %
          ("READS", "WRITES", "R_KB", "W_KB", "FILE"))

    mounts = read_mounts()
    items = sorted(counts.items(), key=sort_key, reverse=True)
    for k, v in items[:args.maxrows]:
        print("%-7d %-7d %-10d %-10d %s" % (v.reads, v.writes,
              v.rbytes // 1024, v.wbytes // 1024,
              printable(file_name(k, mounts))))
    if not args.cumulative:
        counts.clear()

    countdown -= 1
    if exiting or countdown == 0:
        print("Detaching...")
        exit()
