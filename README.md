fileiotop  Block I/O (submit_bio) attributed to files.
           For Linux, uses BCC, eBPF.

Unlike filetop (which counts read()/write() calls at the VFS layer, including
page cache hits), this counts I/O actually submitted to block devices:

 - Buffered reads and writeback: the file is found from the first page in
   the bio (page->mapping->host), so writeback done by kworker/flusher
   threads is still charged to the right file.
 - Direct I/O: the pages belong to the user buffer, so the file is
   remembered for the duration of __iomap_dio_rw() (ext4, xfs, btrfs, ...).
 - Filesystem metadata (journal, bitmaps, inode tables) goes through the
   block device's own page cache and is reported as "[metadata <dev>]".

USAGE: fileiotop.py [-h] [-C] [-c] [-r MAXROWS] [-s SORT] [interval] [count]
