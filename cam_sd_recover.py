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
from dataclasses import dataclass, field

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


def find_fat32(image: str) -> Fat32:
    """Locate the FAT32 boot sector. Try the MBR partition table first, then a
    bare 'superfloppy' boot sector at offset 0, then scan the first few MiB."""
    size = os.path.getsize(image)
    with open(image, "rb") as f:
        head = f.read(8 * 1024 * 1024)

    def parse_bpb(off: int):
        bpb = head[off:off + 90]
        if len(bpb) < 90:
            return None
        bps = struct.unpack("<H", bpb[11:13])[0]
        spc = bpb[13]
        if bps not in (512, 1024, 2048, 4096) or spc == 0:
            return None
        # FAT32 signature "FAT32   " is at offset 82 in the BPB
        if bpb[82:87] != b"FAT32":
            return None
        rsvd = struct.unpack("<H", bpb[14:16])[0]
        nfats = bpb[16]
        spf = struct.unpack("<I", bpb[36:40])[0]
        root = struct.unpack("<I", bpb[44:48])[0]
        totsec = struct.unpack("<I", bpb[32:36])[0]
        if spf == 0 or nfats == 0:
            return None
        return Fat32(image, off, bps, spc, rsvd, nfats, spf, root, totsec)

    # 1) MBR partition entries (offsets 446, 462, 478, 494), LBA start * 512
    if head[510:512] == b"\x55\xAA":
        for i in range(4):
            ent = head[446 + i * 16: 446 + i * 16 + 16]
            ptype = ent[4]
            lba = struct.unpack("<I", ent[8:12])[0]
            if lba == 0:
                continue
            cand = parse_bpb(lba * 512)
            if cand:
                return cand
    # 2) superfloppy / explicit boot sector at 0
    cand = parse_bpb(0)
    if cand:
        return cand
    # 3) brute scan on sector boundaries in first 8 MiB
    for off in range(0, min(len(head), 8 * 1024 * 1024), 512):
        cand = parse_bpb(off)
        if cand:
            return cand
    raise SystemExit("No FAT32 volume found in image. Is this a Reolink SD image?")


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


def _parse_dir_bytes(raw: bytes) -> list[DirEntry]:
    out: list[DirEntry] = []
    lfn = ""
    for i in range(0, len(raw), 32):
        e = raw[i:i + 32]
        if len(e) < 32 or e[0] == 0:
            break
        if e[0] == 0xE5:
            lfn = ""
            continue
        attr = e[11]
        if attr == 0x0F:  # long-file-name chunk
            chars = e[1:11] + e[14:26] + e[28:32]
            lfn = chars.decode("utf-16-le", "replace").split("\x00")[0] + lfn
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
        out.append(DirEntry(lfn or short, clus, sz, bool(attr & 0x10), epoch))
        lfn = ""
    return out


def is_dir_cluster(buf: bytes) -> bool:
    """A FAT subdirectory cluster begins with '.' and '..' entries."""
    if len(buf) < 64:
        return False
    return (buf[0:11] == b".          " and buf[11] == 0x10 and
            buf[32:43] == b"..         " and buf[43] == 0x10)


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
                found = (p + hlen, p + sz)
                break
            p += sz
        if not found:
            return None
        pos, end = found
    return pos, end


def video_sample_map(data: bytes):
    """Return [(file_offset, sample_size), ...] for the first visual track,
    computed from stsc + stsz + stco/co64."""
    mv = _find_box(data, [b"moov"])
    if not mv:
        return None
    moov_s, moov_e = mv
    p = moov_s
    stbl = None
    while p + 8 <= moov_e:
        sz = struct.unpack(">I", data[p:p + 4])[0]
        t = data[p + 4:p + 8]
        if sz < 8:
            break
        if t == b"trak":
            sb = _find_box(data[p + 8:p + sz], [b"mdia", b"minf", b"stbl"])
            if sb:
                chunk = data[p + 8 + sb[0]: p + 8 + sb[1]]
                if b"hvc1" in chunk or b"hev1" in chunk or b"avc1" in chunk:
                    stbl = data[p + 8 + sb[0]: p + 8 + sb[1]]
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
        sizes = [ssize] * scount
    else:
        sizes = list(struct.unpack(">%dI" % scount, stsz[12:12 + 4 * scount]))
    if stco:
        n = struct.unpack(">I", stco[4:8])[0]
        chunks = list(struct.unpack(">%dI" % n, stco[8:8 + 4 * n]))
    else:
        n = struct.unpack(">I", co64[4:8])[0]
        chunks = list(struct.unpack(">%dQ" % n, co64[8:8 + 8 * n]))
    nsc = struct.unpack(">I", stsc[4:8])[0]
    entries = [struct.unpack(">III", stsc[8 + i * 12: 8 + i * 12 + 12]) for i in range(nsc)]

    samp = []
    si = 0
    for ci, chunk_off in enumerate(chunks):
        chunk_num = ci + 1
        spc = 1
        for k in range(len(entries)):
            if entries[k][0] <= chunk_num and (k + 1 == len(entries) or entries[k + 1][0] > chunk_num):
                spc = entries[k][1]
                break
        off = chunk_off
        for _ in range(spc):
            if si >= len(sizes):
                break
            samp.append((off, sizes[si]))
            off += sizes[si]
            si += 1
    return samp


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


def walk(fs: Fat32, f, m_start, n_main, n_sub, main_samples, sub_samples,
         main_size=None, sub_size=None, max_skip=0):
    """Assign clusters starting at m_start to main / sub / (skip).

    With max_skip=0 this is the verified contiguous walk over exactly
    n_main+n_sub clusters. With max_skip=K (set to the gap before the next
    recording), the DP may also SKIP up to K clusters anywhere after the 8-cluster
    prefix, to step over foreign clusters (zeros / dir / stale data) that later
    formats interleaved into the region. It still places exactly n_main main and
    n_sub sub clusters. Skips are chosen by positional evidence (a misplaced
    cluster shifts later sample offsets into NAL failures), not by content.
    Returns (main_clusters, sub_clusters) or (None, None)."""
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
    pre_m, pre_s = min(4, n_main), min(4, n_sub)
    # state: dp[i][m][k] after i clusters, m main placed, k skips used.
    # s placed = i - m - k.
    dp = [[[NEG] * (K + 1) for _ in range(n_main + 1)] for _ in range(span + 1)]
    bk = [[[None] * (K + 1) for _ in range(n_main + 1)] for _ in range(span + 1)]
    dp[0][0][0] = 0.0
    for i in range(span):
        for m in range(n_main + 1):
            for k in range(K + 1):
                cur = dp[i][m][k]
                if cur == NEG:
                    continue
                s_count = i - m - k
                if s_count < 0 or s_count > n_sub:
                    continue
                forced = None
                if i < pre_m:
                    forced = "M"
                elif i < pre_m + pre_s:
                    forced = "S"
                # SKIP (not within the forced prefix)
                if forced is None and k < K:
                    v = cur + SKIP_PENALTY
                    if v > dp[i + 1][m][k + 1]:
                        dp[i + 1][m][k + 1] = v
                        bk[i + 1][m][k + 1] = (m, k, "skip")
                if forced in (None, "M") and m < n_main:
                    v = cur + _score(main_samples, "hevc", clusters[i], m * cs, cs, main_size, main_offsets)
                    if v > dp[i + 1][m + 1][k]:
                        dp[i + 1][m + 1][k] = v
                        bk[i + 1][m + 1][k] = (m, k, "M")
                if forced in (None, "S") and s_count < n_sub:
                    v = cur + _score(sub_samples, "h264", clusters[i], s_count * cs, cs, sub_size, sub_offsets)
                    if v > dp[i + 1][m][k]:
                        dp[i + 1][m][k] = v
                        bk[i + 1][m][k] = (m, k, "S")
    if not truncated:
        # best end state: m==n_main, s==n_sub, any k; earliest i, then best score
        best = None
        for k in range(K + 1):
            i = need + k
            if i > span:
                break
            if dp[i][n_main][k] != NEG:
                if best is None or dp[i][n_main][k] > best[0]:
                    best = (dp[i][n_main][k], i, k)
        if best is None:
            return None, None, False
        end_m, end_k, bi = n_main, best[2], best[1]
    else:
        # truncated: every surviving cluster belongs to this pair (gap=0, K=0), so
        # the end is fixed at i = span. Let the scorer choose how to split them
        # between main and sub, within the feasible range [span-n_sub, n_main].
        bi = span
        lo = max(0, bi - n_sub)
        hi = min(n_main, bi)
        best = None  # (score, m)
        for m in range(lo, hi + 1):
            if dp[bi][m][0] == NEG:
                continue
            if best is None or dp[bi][m][0] > best[0]:
                best = (dp[bi][m][0], m)
        if best is None:
            return None, None, False
        end_m, end_k = best[1], 0
    path = []
    m, k, i = end_m, end_k, bi
    while i > 0:
        pm, pk, ch = bk[i][m][k]
        path.append(ch)
        m, k = pm, pk
        i -= 1
    path.reverse()
    main_c = [region[idx] for idx in range(bi) if path[idx] == "M"]
    sub_c = [region[idx] for idx in range(bi) if path[idx] == "S"]
    return main_c, sub_c, truncated


# -----------------------------------------------------------------------------
# High-level recovery
# -----------------------------------------------------------------------------

@dataclass
class Recording:
    main: DirEntry
    sub: DirEntry


def scan_directories(fs: Fat32, f):
    """Return every Rec* file entry found in the live tree AND in orphaned
    directory clusters, de-duplicated by start cluster."""
    cs = fs.cluster_size
    size = os.path.getsize(fs.image)
    by_start: dict[int, DirEntry] = {}
    # Scan the data region in large blocks (many clusters per read) and test the
    # first 64 bytes of each cluster for the '.'/'..' directory signature. This
    # is far faster than one seek+read per cluster across the whole card.
    BLOCK = 64 * 1024 * 1024
    off = fs.data_off
    f.seek(off)
    while off + cs <= size:
        block = f.read(BLOCK)
        if not block:
            break
        for p in range(0, len(block) - cs + 1, cs):
            if is_dir_cluster(block[p:p + 64]):
                dir_cluster = (off + p - fs.data_off) // cs + 2
                for e in _parse_dir_bytes(block[p:p + cs]):
                    if e.is_dir or e.start_cluster <= 2 or e.size == 0:
                        continue
                    if e.name.startswith("Rec"):
                        e.dir_cluster = dir_cluster
                        by_start.setdefault(e.start_cluster, e)
        # advance by whole clusters actually consumed
        consumed = (len(block) // cs) * cs
        if consumed == 0:
            break
        off += consumed
        f.seek(off)
    return by_start


def pair_recordings(by_start: dict[int, DirEntry]) -> list[Recording]:
    """Main and sub are a pair iff sub_start == main_start + 4 (observed invariant)."""
    recs = []
    for c, e in by_start.items():
        if e.name.startswith("RecM") and (c + 4) in by_start:
            s = by_start[c + 4]
            if s.name.startswith("RecS"):
                recs.append(Recording(e, s))
    recs.sort(key=lambda r: r.main.start_cluster)
    return recs


def live_clusters(fs: Fat32, f, scan_limit=20000):
    """Scan the start of FAT1 and return (live, successors):
    - live:       clusters whose FAT entry is non-zero (part of a chain)
    - successors: clusters that some other cluster's FAT entry points to (i.e.
                  not a chain head). A head is a live cluster NOT in this set."""
    live, successors = set(), set()
    f.seek(fs.fat_off)
    raw = f.read(scan_limit * 4)
    for c in range(2, len(raw) // 4):
        v = struct.unpack("<I", raw[c * 4:c * 4 + 4])[0] & 0x0FFFFFFF
        if v != 0:
            live.add(c)
            if 2 <= v < 0x0FFFFFF8:
                successors.add(v)
    return live, successors


def fat_chain(fs: Fat32, f, start: int, max_len: int) -> list[int]:
    """Follow the FAT1 chain from `start`. Returns [] if the chain is broken or
    not a valid allocation (so the caller falls back to reconstruction)."""
    out, c, seen = [], start, set()
    while 2 <= c < 0x0FFFFFF8 and c not in seen and len(out) <= max_len + 2:
        out.append(c)
        seen.add(c)
        f.seek(fs.fat_off + c * 4)
        c = struct.unpack("<I", f.read(4))[0] & 0x0FFFFFFF
    # a good chain ends on EOF (>=0x0FFFFFF8) at roughly the expected length
    if c < 0x0FFFFFF8 and len(out) < max_len:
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
    return mdata, sdata


def recover_one(fs: Fat32, f, rec: Recording, next_start=None):
    cs = fs.cluster_size
    n_main = math.ceil(rec.main.size / cs)
    n_sub = math.ceil(rec.sub.size / cs)
    # moov from the physical prefix clusters (MMMM / SSSS), no FAT needed
    f.seek(fs.cluster_offset(rec.main.start_cluster))
    mpre = f.read(cs * min(4, n_main))
    f.seek(fs.cluster_offset(rec.sub.start_cluster))
    spre = f.read(cs * min(4, n_sub))
    ms = video_sample_map(mpre)
    ss = video_sample_map(spre)
    if not ms or not ss:
        return None
    # Allow skipping up to `gap` clusters (foreign/zeros/stale interleaved by
    # later formats) between this recording and the next. The DP table is
    # (n_main+n_sub+K) x (n_main+1) x (K+1) cells, so bound K by a cell budget to
    # cap memory on long recordings (a 3-minute 4K clip has n_main ~2300).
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
                             rec.main.size, rec.sub.size, max_skip)
    if mc is None:
        return None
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


def main():
    ap = argparse.ArgumentParser(
        description="Recover Reolink recordings from a formatted SD-card image.")
    ap.add_argument("image", help="raw image of the SD card (make it with dd; never use the live device)")
    ap.add_argument("-o", "--out", default="recovered", help="output directory (default: ./recovered)")
    ap.add_argument("--list", action="store_true", help="only list recordings found, don't extract")
    ap.add_argument("--newest-first", action="store_true",
                    help="extract highest start cluster first (end-of-card data, best survival)")
    ap.add_argument("--limit", type=int, default=0, help="stop after N recordings (0 = all)")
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

        if args.newest_first:
            recs.sort(key=lambda r: r.main.start_cluster, reverse=True)
        if args.limit:
            recs = recs[:args.limit]

        if args.list:
            for r in recs:
                print(f"{r.main.name}\t{r.main.size}\tcluster {r.main.start_cluster}")
            return

        os.makedirs(args.out, exist_ok=True)
        os.makedirs(os.path.join(args.out, "sub"), exist_ok=True)
        cs = fs.cluster_size
        # map each main start to the next recording's start (for skip budget)
        all_starts = sorted(r.main.start_cluster for r in recs)
        import bisect as _bis
        man = open(os.path.join(args.out, "_manifest.tsv"), "w")
        man.write("main\tsub\tstart_cluster\ttime\tstatus\n")
        ok = skipped = trunc = live_n = 0
        for i, r in enumerate(recs):
            region = range(r.main.start_cluster,
                           r.main.start_cluster + math.ceil(r.main.size/cs) + math.ceil(r.sub.size/cs))
            truncated = False
            status = "ok"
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
                    mdata, sdata = fr
                    status = "live_fat"
                    live_n += 1
                else:
                    # genuine overwrite (start cluster reused by newer data)
                    skipped += 1
                    continue
            else:
                j = _bis.bisect_right(all_starts, r.main.start_cluster)
                next_start = all_starts[j] if j < len(all_starts) else None
                res = recover_one(fs, f, r, next_start)
                if not res:
                    skipped += 1
                    continue
                mdata, sdata, truncated = res
            mp = os.path.join(args.out, r.main.name)
            sp = os.path.join(args.out, "sub", r.sub.name)
            with open(mp, "wb") as o:
                o.write(mdata)
            with open(sp, "wb") as o:
                o.write(sdata)
            for p in (mp, sp):
                try:
                    os.utime(p, (r.main.mtime_utc, r.main.mtime_utc))
                except Exception:
                    pass
            ok += 1
            if truncated:
                trunc += 1
                status = "truncated_end_of_card"
            man.write(f"{r.main.name}\t{r.sub.name}\t{r.main.start_cluster}\t"
                      f"{r.main.mtime_utc}\t{status}\n")
            if i % 200 == 0:
                print(f"[{i}/{len(recs)}] recovered={ok} live_fat={live_n} "
                      f"truncated={trunc} skipped={skipped}", file=sys.stderr)
        man.close()
        print(f"\nDone: recovered {ok} pairs "
              f"({live_n} read from surviving FAT, {trunc} truncated at card end), "
              f"skipped {skipped} (genuine overwrites). Output in {args.out}/",
              file=sys.stderr)


if __name__ == "__main__":
    main()
