#!/usr/bin/env python3
"""
cam-sd-recover — recover security-camera recordings from a formatted FAT32 SD card.

Built and verified on Reolink, which (like other cameras that write the same way)
stores each event as a PAIR of MP4 files on a FAT32 card:

    RecM..._<date>_<start>_<end>_...mp4   main stream   (HEVC, full resolution)
    RecS..._<date>_<start>_<end>_...mp4   sub  stream   (H.264, low resolution)

They are written INTERLEAVED, cluster by cluster, into one contiguous region.

When the card is reformatted (often by the camera itself, which labels the
partition type 0x83 "Linux" so a desktop OS calls it "unreadable"), the main FAT
and root directory are wiped, but:

  * the per-day sub-directory clusters usually SURVIVE, scattered across the card,
    giving back every recording's NAME, TIMESTAMP, exact SIZE and START cluster;
  * the recording data itself survives wherever newer recording hasn't overwritten
    it (end-of-card data survives longest, because cameras wrap around).

What's lost is the FAT chain, so you can't just follow clusters. This tool
RECONSTRUCTS each file's cluster chain without the FAT, using a Viterbi/DP walk
that assigns each physical cluster to the main or sub stream by validating it
against that stream's own sample map (from the intact moov atom in the file head).

It is read-only with respect to the card: always work on an image (`dd`), never
the live device.

Verified: on a card where the live FAT still existed, this reconstructed 106/106
known chains byte-for-byte without reading the FAT.

Author: @kcem  ·  License: MIT
"""
from __future__ import annotations
import argparse
import bisect
import calendar
import math
import os
import struct
import sys
from dataclasses import dataclass

# -----------------------------------------------------------------------------
# FAT32 geometry (auto-detected from the image; no hardcoded offsets)
# -----------------------------------------------------------------------------

@dataclass
class Fat32:
    image: str
    part_off: int          # byte offset of the FAT32 volume within the image
    bytes_per_sector: int
    sectors_per_cluster: int
    reserved_sectors: int
    num_fats: int
    sectors_per_fat: int
    root_cluster: int
    total_sectors: int

    @property
    def cluster_size(self) -> int:
        return self.bytes_per_sector * self.sectors_per_cluster

    @property
    def fat_off(self) -> int:
        return self.part_off + self.reserved_sectors * self.bytes_per_sector

    @property
    def data_off(self) -> int:
        return self.fat_off + self.num_fats * self.sectors_per_fat * self.bytes_per_sector

    @property
    def last_cluster(self) -> int:
        """Highest valid data cluster number in the volume."""
        data_sectors = self.total_sectors - (self.reserved_sectors +
                                             self.num_fats * self.sectors_per_fat)
        return (data_sectors // self.sectors_per_cluster) + 1  # clusters count from 2

    def cluster_offset(self, c: int) -> int:
        return self.data_off + (c - 2) * self.cluster_size


def parse_bpb(image: str, off: int, bpb: bytes) -> Fat32 | None:
    """Parse a FAT32 boot sector read from byte offset `off`; None if it isn't one."""
    if len(bpb) < 90:
        return None
    bps = struct.unpack("<H", bpb[11:13])[0]
    spc = bpb[13]
    if bps not in (512, 1024, 2048, 4096) or spc == 0 or spc & (spc - 1):
        return None
    # FAT32 signature "FAT32   " is at offset 82 in the BPB
    if bpb[82:87] != b"FAT32":
        return None
    rsvd = struct.unpack("<H", bpb[14:16])[0]
    nfats = bpb[16]
    spf = struct.unpack("<I", bpb[36:40])[0]
    root = struct.unpack("<I", bpb[44:48])[0]
    totsec = struct.unpack("<I", bpb[32:36])[0] or struct.unpack("<H", bpb[19:21])[0]
    if spf == 0 or nfats == 0 or rsvd == 0 or root < 2:
        return None
    fs = Fat32(image, off, bps, spc, rsvd, nfats, spf, root, totsec)
    if fs.last_cluster < 2:
        return None
    return fs


def find_fat32(image: str) -> Fat32:
    """Locate the FAT32 boot sector. Try the MBR partition table first, then a
    bare 'superfloppy' boot sector at offset 0, then scan the first few MiB."""
    with open(image, "rb") as f:
        head = f.read(8 * 1024 * 1024)
        # 1) MBR partition entries (offsets 446, 462, 478, 494), LBA start * 512.
        #    Read the boot sector from the file: a partition may start past `head`.
        #    An entry counts only if it points at a valid FAT32 boot sector, so a
        #    superfloppy's boot code read as a table is very unlikely to match,
        #    and a real partition wins over a stale boot sector left at offset 0.
        if head[510:512] == b"\x55\xAA":
            for i in range(4):
                ent = head[446 + i * 16: 446 + i * 16 + 16]
                lba = struct.unpack("<I", ent[8:12])[0]
                if lba == 0:
                    continue
                f.seek(lba * 512)
                cand = parse_bpb(image, lba * 512, f.read(90))
                if cand:
                    return cand
    # 2) superfloppy boot sector at offset 0, then a brute scan on sector
    #    boundaries in the first 8 MiB. If the primary boot sector is damaged
    #    the scan can find the backup copy (usually 6 sectors in), which would
    #    shift every offset; that case is not detected.
    for off in range(0, len(head), 512):
        cand = parse_bpb(image, off, head[off:off + 90])
        if cand:
            return cand
    raise SystemExit("No FAT32 volume found in the image.")


# -----------------------------------------------------------------------------
# FAT directory parsing (live tree and orphaned clusters)
# -----------------------------------------------------------------------------

@dataclass
class DirEntry:
    name: str          # long name if present, else 8.3
    start_cluster: int
    size: int
    is_dir: bool
    mtime_utc: int     # epoch seconds (FAT time is stored as the camera's UTC)
    dir_cluster: int = -1  # cluster that held this entry (set during scan)
    has_lfn: bool = False  # name comes from a complete, checksummed long name


def _lfn_checksum(short11: bytes) -> int:
    s = 0
    for b in short11:
        s = (((s & 1) << 7) + (s >> 1) + b) & 0xFF
    return s


def _parse_dir_bytes(raw: bytes) -> list[DirEntry]:
    """Parse 32-byte directory entries. A long name is used only when its chunks
    are complete (first chunk flagged 0x40, ordinals counting down to 1) and their
    checksum matches the 8.3 entry; otherwise the 8.3 name is used. This matters
    for a directory's continuation cluster, which can begin mid-long-name."""
    out: list[DirEntry] = []
    lfn, lfn_next, lfn_sum = "", -1, None
    for i in range(0, len(raw), 32):
        e = raw[i:i + 32]
        if len(e) < 32 or e[0] == 0:
            break
        if e[0] == 0xE5:
            lfn, lfn_next, lfn_sum = "", -1, None
            continue
        attr = e[11]
        if attr == 0x0F:  # long-file-name chunk
            seq, chk = e[0], e[13]
            chunk = (e[1:11] + e[14:26] + e[28:32]).decode("utf-16-le", "replace").split("\x00")[0]
            if seq & 0x40 and 1 <= (seq & 0x1F) <= 20:
                lfn, lfn_next, lfn_sum = chunk, (seq & 0x1F) - 1, chk
            elif lfn_sum is not None and chk == lfn_sum and (seq & 0x1F) == lfn_next > 0:
                lfn, lfn_next = chunk + lfn, lfn_next - 1
            else:
                lfn, lfn_next, lfn_sum = "", -1, None
            continue
        long_ok = bool(lfn) and lfn_next == 0 and lfn_sum == _lfn_checksum(e[0:11])
        lfn_full = lfn if long_ok else ""
        lfn, lfn_next, lfn_sum = "", -1, None
        if attr & 0x08:  # volume label
            continue
        name = e[0:8].decode("latin1", "replace").rstrip()
        ext = e[8:11].decode("latin1", "replace").rstrip()
        short = name + ("." + ext if ext else "")
        hi = struct.unpack("<H", e[20:22])[0]
        lo = struct.unpack("<H", e[26:28])[0]
        clus = (hi << 16) | lo
        sz = struct.unpack("<I", e[28:32])[0]
        wt = struct.unpack("<H", e[22:24])[0]
        wd = struct.unpack("<H", e[24:26])[0]
        yr = ((wd >> 9) & 0x7F) + 1980
        mo = (wd >> 5) & 0xF
        dy = wd & 0x1F
        hh = (wt >> 11) & 0x1F
        mm = (wt >> 5) & 0x3F
        ss = (wt & 0x1F) * 2
        try:
            epoch = calendar.timegm((yr, mo, dy, hh, mm, ss, 0, 0, 0))
        except Exception:
            epoch = 0
        out.append(DirEntry(lfn_full or short, clus, sz, bool(attr & 0x10), epoch,
                            has_lfn=bool(lfn_full)))
    return out


def is_dir_cluster(buf: bytes) -> bool:
    """A FAT subdirectory's FIRST cluster begins with '.' and '..' entries."""
    if len(buf) < 64:
        return False
    return (buf[0:11] == b".          " and buf[11] == 0x10 and
            buf[32:43] == b"..         " and buf[43] == 0x10)


_BAD_83 = frozenset(b'"*+,./:;<=>?[\\]|') | frozenset(range(0x61, 0x7B))


def _is_lfn_entry(e) -> bool:
    seq = e[0]
    return (e[11] == 0x0F and e[12] == 0 and e[26:28] == b"\0\0"
            and 1 <= (seq & 0x1F) <= 20 and not (seq & 0xA0))


def _is_short_entry(e, last_cluster: int) -> bool:
    """Structural check of an 8.3 entry: printable upper-case name, no volume
    label or reserved attribute bits, only case flags in byte 12, and a start
    cluster inside the volume."""
    attr = e[11]
    if attr & 0xC8 or e[12] & 0xE7 or e[0] == 0x20:
        return False
    if any(b < 0x20 or b in _BAD_83 for b in e[0:11]):
        return False
    clus = (e[20] | e[21] << 8) << 16 | e[26] | e[27] << 8
    return clus <= last_cluster


def is_dir_continuation(buf, last_cluster: int) -> bool:
    """A directory's LATER cluster has no '.'/'..'. After any deleted (0xE5)
    slots it begins with a well-formed long-name entry or 8.3 entry; a long
    name can be cut at the cluster boundary, so either may come first."""
    i = 0
    while i + 32 <= len(buf) and buf[i] == 0xE5:
        i += 32
    if i + 32 > len(buf):
        return False
    e = buf[i:i + 32]
    return _is_lfn_entry(e) or _is_short_entry(e, last_cluster)


# -----------------------------------------------------------------------------
# MP4 moov parsing -> per-sample (file_offset, size) for the first video track
# -----------------------------------------------------------------------------

def _find_box(data: bytes, path: list[bytes]):
    pos, end = 0, len(data)
    for want in path:
        found = None
        p = pos
        while p + 8 <= end:
            sz = struct.unpack(">I", data[p:p + 4])[0]
            t = data[p + 4:p + 8]
            hlen = 8
            if sz == 1:
                if p + 16 > end:
                    break
                sz = struct.unpack(">Q", data[p + 8:p + 16])[0]
                hlen = 16
            if sz < 8:
                break
            if t == want:
                # clamp: a box may claim more bytes than the buffer holds
                found = (p + hlen, min(p + sz, end))
                break
            p += sz
        if not found:
            return None
        pos, end = found
    return pos, end


CODECS = {b"hvc1": "hevc", b"hev1": "hevc", b"avc1": "h264", b"avc3": "h264"}


def video_sample_map(data: bytes):
    """Return (codec, [(file_offset, sample_size), ...]) for the first HEVC or
    H.264 track, computed from stsd + stsc + stsz + stco/co64; None if the moov
    is missing, truncated or inconsistent (the image is untrusted input)."""
    try:
        return _video_sample_map(data)
    except (struct.error, IndexError, ValueError):
        return None


def _video_sample_map(data: bytes):
    mv = _find_box(data, [b"moov"])
    if not mv:
        return None
    moov_s, moov_e = mv
    p = moov_s
    stbl = codec = None
    while p + 8 <= moov_e:
        sz = struct.unpack(">I", data[p:p + 4])[0]
        t = data[p + 4:p + 8]
        if sz < 8:
            break
        if t == b"trak":
            sb = _find_box(data[p + 8:p + sz], [b"mdia", b"minf", b"stbl"])
            if sb:
                cand = data[p + 8 + sb[0]: p + 8 + sb[1]]
                sd = _find_box(cand, [b"stsd"])
                # stsd: version/flags(4), entry_count(4), then size(4) + format(4)
                fmt = cand[sd[0] + 12:sd[0] + 16] if sd else b""
                if fmt in CODECS:
                    stbl, codec = cand, CODECS[fmt]
                    break
        p += sz
    if stbl is None:
        return None

    def tbl(name):
        b = _find_box(stbl, [name])
        return stbl[b[0]:b[1]] if b else None

    stsz, stco, co64, stsc = tbl(b"stsz"), tbl(b"stco"), tbl(b"co64"), tbl(b"stsc")
    if not stsz or not stsc or not (stco or co64):
        return None
    ssize = struct.unpack(">I", stsz[4:8])[0]
    scount = struct.unpack(">I", stsz[8:12])[0]
    if ssize != 0:
        if scount > len(data):  # cannot have more samples than bytes of moov
            return None
        sizes = [ssize] * scount
    else:
        if 12 + 4 * scount > len(stsz):
            return None
        sizes = list(struct.unpack(">%dI" % scount, stsz[12:12 + 4 * scount]))
    if stco:
        n = struct.unpack(">I", stco[4:8])[0]
        if 8 + 4 * n > len(stco):
            return None
        chunks = list(struct.unpack(">%dI" % n, stco[8:8 + 4 * n]))
    else:
        n = struct.unpack(">I", co64[4:8])[0]
        if 8 + 8 * n > len(co64):
            return None
        chunks = list(struct.unpack(">%dQ" % n, co64[8:8 + 8 * n]))
    nsc = struct.unpack(">I", stsc[4:8])[0]
    if nsc == 0 or 8 + 12 * nsc > len(stsc):
        return None
    entries = [struct.unpack(">III", stsc[8 + i * 12: 8 + i * 12 + 12]) for i in range(nsc)]

    samp = []
    si = ei = 0
    for ci, chunk_off in enumerate(chunks):
        chunk_num = ci + 1
        # stsc runs are sorted by first_chunk: advance to the run covering this chunk
        while ei + 1 < len(entries) and entries[ei + 1][0] <= chunk_num:
            ei += 1
        spc = entries[ei][1] if entries[ei][0] <= chunk_num else 1
        off = chunk_off
        for _ in range(spc):
            if si >= len(sizes):
                break
            samp.append((off, sizes[si]))
            off += sizes[si]
            si += 1
    return (codec, samp) if samp else None


# -----------------------------------------------------------------------------
# The DP/Viterbi cluster walker
# -----------------------------------------------------------------------------

PASS, FAIL = 3.0, -8.0  # asymmetric: a failed NAL check is strong evidence against


def _score(samples, codec, data, logical_start, cluster_size, file_size=None,
           offsets=None):
    """`samples` is a list of (offset, size); `offsets` is the parallel list of
    just the offsets, used to binary-search the first sample touching this
    cluster so the scan is O(samples-in-cluster), not O(all-samples)."""
    L, R = logical_start, logical_start + cluster_size
    s = 0.0
    start_i = bisect.bisect_left(offsets, L - 4) if offsets is not None else 0
    for idx in range(start_i, len(samples)):
        off, size = samples[idx]
        if off + 4 < L:
            continue
        if off >= R:
            break
        rel = off - logical_start
        if rel < 0 or rel + 6 > len(data):
            continue
        length = struct.unpack(">I", data[rel:rel + 4])[0]
        b0, b1 = data[rel + 4], data[rel + 5]
        if codec == "hevc":
            ok = (not (b0 & 0x80)) and b1 == 0x01 and ((b0 >> 1) & 0x3F) <= 40 and 0 < length and 4 + length <= size
        else:
            ok = (not (b0 & 0x80)) and (b0 & 0x1F) in (1, 2, 3, 4, 5, 6, 7, 8, 9) and 0 < length and 4 + length <= size
        s += PASS if ok else FAIL
    # slack-zero tie-break for the file's final logical cluster
    if file_size is not None:
        last_start = (math.ceil(file_size / cluster_size) - 1) * cluster_size
        if logical_start == last_start:
            used = file_size - last_start
            if 0 < used <= cluster_size:
                sec_end = min(((used + 511) // 512) * 512, len(data))
                s += 2.0 if all(b == 0 for b in data[used:sec_end]) else -6.0
    return s


SKIP_PENALTY = -0.5  # mild: skipping a cluster past the prefix costs a little


_M, _S, _SKIP = 1, 2, 3  # back-pointer codes


def walk(fs: Fat32, f, m_start, n_main, n_sub, main_samples, sub_samples,
         main_size=None, sub_size=None, max_skip=0,
         main_codec="hevc", sub_codec="h264"):
    """Assign clusters starting at m_start to main / sub / (skip).

    With max_skip=0 this is the verified contiguous walk over exactly
    n_main+n_sub clusters. With max_skip=K (set to the gap before the next
    recording), the DP may also SKIP up to K clusters anywhere after the 8-cluster
    prefix, to step over foreign clusters (zeros / dir / stale data) that later
    formats interleaved into the region. It still places exactly n_main main and
    n_sub sub clusters. Skips are chosen by positional evidence (a misplaced
    cluster shifts later sample offsets into NAL failures), not by content.
    Returns (main_clusters, sub_clusters, truncated), or (None, None, False).

    Memory: only two score rows are kept; back-pointers are one byte per state
    (the predecessor follows from the move), so the DP state of a 3-minute 4K
    pair takes megabytes, not gigabytes. The region's clusters themselves are
    still held in memory (span x cluster size)."""
    cs = fs.cluster_size
    need = n_main + n_sub
    span = need + max_skip
    # never read past the last valid data cluster of the volume
    last = fs.last_cluster
    truncated = False
    if m_start + need - 1 > last:
        # The recording runs off the end of the card; its tail is physically gone
        # (and, after a loop wrap, overwritten). Recover the surviving head: run
        # the contiguous DP (K=0) over the clusters that remain and accept the best
        # reachable end state instead of requiring the full file.
        truncated = True
        max_skip = 0
        span = last - m_start + 1
        if span < 8:
            return None, None, False
    region = list(range(m_start, m_start + span))
    region = [c for c in region if c <= last]
    clusters = []
    for c in region:
        f.seek(fs.cluster_offset(c))
        clusters.append(f.read(cs))
    span = len(region)
    main_offsets = [o for o, _ in main_samples]
    sub_offsets = [o for o, _ in sub_samples]
    NEG = -1e18
    K = max_skip
    W = K + 1
    pre_m, pre_s = min(4, n_main), min(4, n_sub)
    # state (m, k) after i clusters: m main placed, k skips used, s = i - m - k
    # sub placed. Row i is a flat list indexed m * W + k.
    cur_row = [NEG] * ((n_main + 1) * W)
    cur_row[0] = 0.0
    bk: list[bytearray] = []        # bk[i] holds the move INTO row i + 1
    end_rows: dict[int, list] = {}  # rows an accepted end state may lie in
    for i in range(span):
        nxt = [NEG] * ((n_main + 1) * W)
        back = bytearray((n_main + 1) * W)
        data = clusters[i]
        m_score: dict[int, float] = {}  # score depends only on (i, m) ...
        s_score: dict[int, float] = {}  # ... or (i, s): compute once per row
        forced = None
        if i < pre_m:
            forced = "M"
        elif i < pre_m + pre_s:
            forced = "S"
        # only m in [i - n_sub - K, i] can be reachable
        for m in range(max(0, i - n_sub - K), min(i, n_main) + 1):
            base = m * W
            for k in range(W):
                cur = cur_row[base + k]
                if cur == NEG:
                    continue
                s_count = i - m - k
                if s_count < 0 or s_count > n_sub:
                    continue
                # SKIP (not within the forced prefix)
                if forced is None and k < K:
                    v = cur + SKIP_PENALTY
                    if v > nxt[base + k + 1]:
                        nxt[base + k + 1] = v
                        back[base + k + 1] = _SKIP
                if forced in (None, "M") and m < n_main:
                    sc = m_score.get(m)
                    if sc is None:
                        sc = m_score[m] = _score(main_samples, main_codec, data, m * cs, cs,
                                                 main_size, main_offsets)
                    v = cur + sc
                    if v > nxt[base + W + k]:
                        nxt[base + W + k] = v
                        back[base + W + k] = _M
                if forced in (None, "S") and s_count < n_sub:
                    sc = s_score.get(s_count)
                    if sc is None:
                        sc = s_score[s_count] = _score(sub_samples, sub_codec, data, s_count * cs, cs,
                                                       sub_size, sub_offsets)
                    v = cur + sc
                    if v > nxt[base + k]:
                        nxt[base + k] = v
                        back[base + k] = _S
        bk.append(back)
        cur_row = nxt
        if (not truncated and need <= i + 1 <= need + K) or (truncated and i + 1 == span):
            end_rows[i + 1] = nxt
    if not truncated:
        # best end state: m==n_main, s==n_sub, any k; best score, earliest i on ties
        best = None
        for k in range(K + 1):
            i = need + k
            if i > span:
                break
            v = end_rows[i][n_main * W + k]
            if v != NEG:
                if best is None or v > best[0]:
                    best = (v, i, k)
        if best is None:
            return None, None, False
        end_m, end_k, bi = n_main, best[2], best[1]
    else:
        # truncated: every surviving cluster belongs to this pair (gap=0, K=0), so
        # the end is fixed at i = span. Let the scorer choose how to split them
        # between main and sub, within the feasible range [span-n_sub, n_main].
        bi = span
        row = end_rows.get(bi)
        if row is None:
            return None, None, False
        lo = max(0, bi - n_sub)
        hi = min(n_main, bi)
        best = None  # (score, m)
        for m in range(lo, hi + 1):
            v = row[m * W]
            if v == NEG:
                continue
            if best is None or v > best[0]:
                best = (v, m)
        if best is None:
            return None, None, False
        end_m, end_k = best[1], 0
    path = []
    m, k, i = end_m, end_k, bi
    while i > 0:
        move = bk[i - 1][m * W + k]
        path.append(move)
        if move == _M:
            m -= 1
        elif move == _SKIP:
            k -= 1
        elif move != _S:
            raise AssertionError("walk: broken back-pointer chain")
        i -= 1
    path.reverse()
    main_c = [region[idx] for idx in range(bi) if path[idx] == _M]
    sub_c = [region[idx] for idx in range(bi) if path[idx] == _S]
    return main_c, sub_c, truncated


# -----------------------------------------------------------------------------
# High-level recovery
# -----------------------------------------------------------------------------

@dataclass
class Recording:
    main: DirEntry
    sub: DirEntry


def _prefer(new: DirEntry, old: DirEntry) -> bool:
    """Two directory generations can list the same start cluster. Prefer a
    complete long name over an 8.3 fallback; otherwise keep the first seen."""
    return new.has_lfn and not old.has_lfn


def scan_directories(fs: Fat32, f):
    """Return every Rec* file entry found in directory clusters anywhere on the
    card (first clusters, which start with '.'/'..', and continuation clusters),
    de-duplicated by start cluster."""
    cs = fs.cluster_size
    size = os.path.getsize(fs.image)
    by_start: dict[int, DirEntry] = {}
    # Scan the data region in large blocks (many clusters per read) and test the
    # head of each cluster for a directory signature. This is far faster than
    # one seek+read per cluster across the whole card.
    BLOCK = 64 * 1024 * 1024
    off = fs.data_off
    f.seek(off)
    while off + cs <= size:
        block = f.read(BLOCK)
        if not block:
            break
        view = memoryview(block)  # zero-copy cluster slices
        for p in range(0, len(block) - cs + 1, cs):
            if (is_dir_cluster(block[p:p + 64])
                    or is_dir_continuation(view[p:p + cs], fs.last_cluster)):
                dir_cluster = (off + p - fs.data_off) // cs + 2
                for e in _parse_dir_bytes(block[p:p + cs]):
                    if e.is_dir or e.start_cluster <= 2 or e.size == 0:
                        continue
                    if e.start_cluster > fs.last_cluster:
                        continue
                    if e.name[:3].lower() == "rec":
                        e.dir_cluster = dir_cluster
                        old = by_start.get(e.start_cluster)
                        if old is None or _prefer(e, old):
                            by_start[e.start_cluster] = e
        # advance by whole clusters actually consumed
        consumed = (len(block) // cs) * cs
        if consumed == 0:
            break
        off += consumed
        f.seek(off)
    return by_start


def pair_recordings(by_start: dict[int, DirEntry]) -> list[Recording]:
    """Main and sub are a pair iff sub_start == main_start + 4 (observed invariant).
    The prefix test ignores case, so an 8.3 fallback name such as RECM02~1.MP4
    pairs like the long one; a hashed 8.3 name (RE90B5~8.MP4) does not."""
    recs = []
    for c, e in by_start.items():
        if e.name[:4].lower() == "recm" and (c + 4) in by_start:
            s = by_start[c + 4]
            if s.name[:4].lower() == "recs":
                recs.append(Recording(e, s))
    recs.sort(key=lambda r: r.main.start_cluster)
    return recs


def live_clusters(fs: Fat32, f):
    """Read the whole of FAT1 and return (live, successors):
    - live:       clusters whose FAT entry is non-zero (part of a chain)
    - successors: clusters that some other cluster's FAT entry points to (i.e.
                  not a chain head). A head is a live cluster NOT in this set."""
    live, successors = set(), set()
    n = min(fs.last_cluster + 1, fs.sectors_per_fat * fs.bytes_per_sector // 4)
    f.seek(fs.fat_off)
    raw = f.read(n * 4)
    for c, (v,) in enumerate(struct.iter_unpack("<I", raw[:len(raw) // 4 * 4])):
        v &= 0x0FFFFFFF
        if c >= 2 and v != 0:
            live.add(c)
            if 2 <= v < 0x0FFFFFF8:
                successors.add(v)
    return live, successors


def fat_chain(fs: Fat32, f, start: int, max_len: int) -> list[int]:
    """Follow the FAT1 chain from `start`. Returns [] if the chain is broken,
    leaves the volume, or is shorter than `max_len` clusters."""
    out, c, seen = [], start, set()
    while 2 <= c <= fs.last_cluster and c not in seen and len(out) <= max_len + 2:
        out.append(c)
        seen.add(c)
        f.seek(fs.fat_off + c * 4)
        c = struct.unpack("<I", f.read(4))[0] & 0x0FFFFFFF
    if len(out) < max_len:
        return []
    return out


def extract_via_fat(fs: Fat32, f, rec: Recording):
    """If the recording's FAT chain survived (card still mounted / camera kept
    recording after a partial format), read both streams straight from the FAT.
    Returns (mdata, sdata) or None if either chain is not intact."""
    cs = fs.cluster_size
    nM = math.ceil(rec.main.size / cs)
    nS = math.ceil(rec.sub.size / cs)
    mc = fat_chain(fs, f, rec.main.start_cluster, nM)
    sc = fat_chain(fs, f, rec.sub.start_cluster, nS)
    if len(mc) < nM or len(sc) < nS:
        return None
    mdata = b"".join(_read_cluster(fs, f, c) for c in mc[:nM])[:rec.main.size]
    sdata = b"".join(_read_cluster(fs, f, c) for c in sc[:nS])[:rec.sub.size]
    if len(mdata) < rec.main.size or len(sdata) < rec.sub.size:
        return None  # chain runs past the end of a short image
    return mdata, sdata


WALK_CELL_LIMIT = 50_000_000  # (n_main+n_sub) * (n_main+1); real 4K clips stay < 10M


def recover_one(fs: Fat32, f, rec: Recording, next_start=None):
    """Returns (mdata, sdata, truncated), or a status string saying why not."""
    cs = fs.cluster_size
    n_main = math.ceil(rec.main.size / cs)
    n_sub = math.ceil(rec.sub.size / cs)
    # a size from a corrupt directory entry must not drive the DP allocation
    if (n_main + n_sub > fs.last_cluster - 1
            or (n_main + n_sub) * (n_main + 1) > WALK_CELL_LIMIT):
        return "bad_size"
    # moov from the physical prefix clusters (MMMM / SSSS), no FAT needed
    f.seek(fs.cluster_offset(rec.main.start_cluster))
    mpre = f.read(cs * min(4, n_main))
    f.seek(fs.cluster_offset(rec.sub.start_cluster))
    spre = f.read(cs * min(4, n_sub))
    mm = video_sample_map(mpre)
    sm = video_sample_map(spre)
    if not mm or not sm:
        return "no_moov"
    (mcodec, ms), (scodec, ss) = mm, sm
    # Allow skipping up to `gap` clusters (foreign/zeros/stale interleaved by
    # later formats) between this recording and the next. The DP visits about
    # (n_main+n_sub+K) x (n_main+1) x (K+1) states, so bound K by a state budget
    # to cap run time on long recordings (a 3-minute 4K clip has n_main ~2300).
    # Memory is bounded separately by WALK_CELL_LIMIT above.
    max_skip = 0
    if next_start is not None and next_start > rec.main.start_cluster:
        gap = next_start - rec.main.start_cluster - (n_main + n_sub)
        CELL_BUDGET = 30_000_000
        # cells ~= (need+K)*(n_main+1)*(K+1); solve a safe K bound cheaply
        need = n_main + n_sub
        k_cap = 64
        while k_cap > 0 and (need + k_cap) * (n_main + 1) * (k_cap + 1) > CELL_BUDGET:
            k_cap //= 2
        max_skip = max(0, min(gap, k_cap))
    mc, sc, truncated = walk(fs, f, rec.main.start_cluster, n_main, n_sub, ms, ss,
                             rec.main.size, rec.sub.size, max_skip, mcodec, scodec)
    if mc is None:
        return "walk_failed"
    mraw = b"".join(_read_cluster(fs, f, c) for c in mc)
    sraw = b"".join(_read_cluster(fs, f, c) for c in sc)
    mdata = mraw[:rec.main.size]
    sdata = sraw[:rec.sub.size]
    # also truncated if the assembled bytes fall short of the directory size
    truncated = truncated or len(mdata) < rec.main.size or len(sdata) < rec.sub.size
    return mdata, sdata, truncated


def _read_cluster(fs, f, c):
    f.seek(fs.cluster_offset(c))
    return f.read(fs.cluster_size)


def safe_name(name: str, fallback: str) -> str:
    """File names come from the (untrusted) image: accept only a plain, printable
    file name of at most 250 bytes, else use `fallback`."""
    ok = (name not in ("", ".", "..")
          and not any(ch in name for ch in "/\\\0")
          and name.isprintable()
          and len(name.encode("utf-8", "replace")) <= 250)  # room for ".part"
    return name if ok else fallback


def _recover_pair(fs, f, r, live, successors, all_starts):
    """Returns (mdata, sdata, status) or (None, None, status)."""
    cs = fs.cluster_size
    region = range(r.main.start_cluster,
                   r.main.start_cluster + math.ceil(r.main.size / cs) + math.ceil(r.sub.size / cs))
    if any(c in live for c in region):
        # A surviving FAT chain covers this region. It is safe to read from
        # the FAT only when this entry is itself live, not a stale entry
        # whose start cluster was reused by a newer file. Require:
        #  (a) the entry's directory cluster is still allocated (live dir), and
        #  (b) the start cluster is a chain HEAD (no live entry points to it).
        head = (r.main.start_cluster not in successors
                and r.sub.start_cluster not in successors)
        live_dir = r.main.dir_cluster in live
        fr = extract_via_fat(fs, f, r) if (head and live_dir) else None
        if fr:
            return fr[0], fr[1], "live_fat"
        return None, None, "overwritten"  # start cluster reused by newer data
    j = bisect.bisect_right(all_starts, r.main.start_cluster)
    next_start = all_starts[j] if j < len(all_starts) else None
    res = recover_one(fs, f, r, next_start)
    if isinstance(res, str):
        return None, None, res
    mdata, sdata, truncated = res
    return mdata, sdata, "truncated_end_of_card" if truncated else "ok"


def _non_negative(v: str) -> int:
    n = int(v)
    if n < 0:
        raise argparse.ArgumentTypeError("must be >= 0")
    return n


def main():
    ap = argparse.ArgumentParser(
        description="Recover security-camera recordings (RecM/RecS pairs) from an "
                    "image of a reformatted FAT32 SD card.")
    ap.add_argument("image", help="raw image of the SD card (make it with dd; never use the live device)")
    ap.add_argument("-o", "--out", default="recovered", help="output directory (default: ./recovered)")
    ap.add_argument("--list", action="store_true", help="only list recordings found, don't extract")
    ap.add_argument("--newest-first", action="store_true",
                    help="extract highest start cluster first (end-of-card data, best survival)")
    ap.add_argument("--limit", type=_non_negative, default=0,
                    help="stop after N recordings (0 = all)")
    args = ap.parse_args()

    fs = find_fat32(args.image)
    print(f"FAT32: cluster={fs.cluster_size//1024}KiB  data@{fs.data_off}  "
          f"part@{fs.part_off}", file=sys.stderr)
    with open(args.image, "rb") as f:
        by_start = scan_directories(fs, f)
        recs = pair_recordings(by_start)
        live, successors = live_clusters(fs, f)
        print(f"found {len(recs)} recording pairs "
              f"({len(by_start)} Rec* entries total)", file=sys.stderr)
        # each main start -> the next recording's start (skip budget). Built from
        # ALL pairs so --limit / --newest-first don't change any recording's result.
        all_starts = sorted(r.main.start_cluster for r in recs)

        if args.newest_first:
            recs.sort(key=lambda r: r.main.start_cluster, reverse=True)
        if args.limit:
            recs = recs[:args.limit]

        def names(r):
            c = r.main.start_cluster
            return (safe_name(r.main.name, f"RecM_cluster{c}.mp4"),
                    safe_name(r.sub.name, f"RecS_cluster{c}.mp4"))

        if args.list:
            for r in recs:
                print(f"{names(r)[0]}\t{r.main.size}\tcluster {r.main.start_cluster}")
            return

        os.makedirs(args.out, exist_ok=True)
        os.makedirs(os.path.join(args.out, "sub"), exist_ok=True)
        counts: dict[str, int] = {}
        written: set[str] = set()
        with open(os.path.join(args.out, "_manifest.tsv"), "w",
                  encoding="utf-8", newline="") as man:
            man.write("main\tsub\tstart_cluster\ttime\tstatus\n")
            for i, r in enumerate(recs):
                mname, sname = names(r)
                if mname in written:  # same name from two directory generations
                    c = r.main.start_cluster
                    stem, ext = os.path.splitext(mname)
                    mname = safe_name(f"{stem}_cluster{c}{ext}", f"RecM_cluster{c}.mp4")
                    stem, ext = os.path.splitext(sname)
                    sname = safe_name(f"{stem}_cluster{c}{ext}", f"RecS_cluster{c}.mp4")
                try:
                    mdata, sdata, status = _recover_pair(fs, f, r, live, successors, all_starts)
                    if mdata is not None:
                        # write both under temporary names, then rename, so a
                        # failure never leaves half a pair behind
                        outs = ((os.path.join(args.out, mname), mdata, r.main.mtime_utc),
                                (os.path.join(args.out, "sub", sname), sdata, r.sub.mtime_utc))
                        try:
                            for path, data, t in outs:
                                with open(path + ".part", "wb") as o:
                                    o.write(data)
                                try:
                                    os.utime(path + ".part", (t, t))
                                except OSError:
                                    pass  # a missing timestamp is not worth losing the file
                        except BaseException:
                            for path, _, _ in outs:
                                if os.path.exists(path + ".part"):
                                    os.remove(path + ".part")
                            raise
                        for path, _, _ in outs:
                            os.replace(path + ".part", path)
                        written.add(mname)
                except Exception as e:  # one bad recording must not end the run
                    status = f"error:{type(e).__name__}"
                    print(f"{mname}: {status}: {e}", file=sys.stderr)
                counts[status] = counts.get(status, 0) + 1
                man.write(f"{mname}\t{sname}\t{r.main.start_cluster}\t"
                          f"{r.main.mtime_utc}\t{status}\n")
                if i % 200 == 0:
                    print(f"[{i}/{len(recs)}] {counts}", file=sys.stderr)
        got = counts.get("ok", 0) + counts.get("live_fat", 0) + counts.get("truncated_end_of_card", 0)
        print(f"\nDone: recovered {got} of {len(recs)} pairs. By status: {counts}. "
              f"Output in {args.out}/ (see _manifest.tsv)", file=sys.stderr)


if __name__ == "__main__":
    main()
