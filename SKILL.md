---
name: cam-sd-recover
description: >-
  Use when recovering Reolink (or similar RecM/RecS dual-stream) camera
  recordings from a FAT32 SD card that was reformatted — including a format done
  by the camera itself, which labels the partition type 0x83 so the OS reports it
  "unreadable". Use when a generic carver (PhotoRec) produced MP4s that play for
  ~1 second then break, or when the main FAT is gone but per-day directory
  clusters survive. Not for intact file systems (just copy the files) or
  single-stream cameras.
---

# cam-sd-recover — Reassemble interleaved camera recordings without a FAT

## When this applies

Reolink cameras store each event as a **pair** written interleaved cluster by
cluster into one region of a FAT32 card:

- `RecM..._<YYYYMMDD>_<start>_<end>_...mp4` — main stream, HEVC/H.265, full res
- `RecS..._<...same timestamps...>_...mp4` — sub stream, H.264, low res

A generic carver assumes contiguous files and glues the other stream's clusters
into the middle, so files decode for ~1 s then fail. After a format the main FAT
and root are wiped, but per-day **directory clusters survive** across the card,
giving each recording's name, timestamp, exact size and start cluster. The FAT
chain is gone, so the chain must be **reconstructed from the video structure**.

## Procedure

1. **Image the card, read-only. Never carve the live device.**
   - Linux: `sudo dd if=/dev/sdX of=card.img bs=4M status=progress`
   - macOS: `sudo dd if=/dev/rdiskN of=card.img bs=4194304 status=progress`
     (find N with `diskutil list`; if macOS offers to "initialize/repair", decline)
   - Tell the user to stop using the card immediately; loop recording overwrites
     oldest-first, so end-of-card data survives longest.

2. **List recoverable recordings:** `python3 cam_sd_recover.py card.img --list`

3. **Recover** (end-of-card first = best survival):
   `python3 cam_sd_recover.py card.img --out recovered --newest-first`
   Main files land in `recovered/`, sub-streams in `recovered/sub/`. File
   modification times come from the FAT entries, which the camera stores as UTC,
   so the OS shows them in local time.

4. **Validate** — decode each file; a correct file shows **zero** ffmpeg errors
   and no AAC "channel element" warning (that warning signals misplaced audio):
   `ffmpeg -v error -i FILE -f null -`
   Validate across the whole date range, not one month: fragmentation left by
   later formats varies by region, so a sample from one period does not certify
   another. The `_manifest.tsv` lists every pair found and its status, including
   the ones not written (`overwritten`, `no_moov`, `walk_failed`, `bad_size`,
   `error:<type>`).

## How the reconstruction works

- Auto-detect FAT32 geometry from the image (MBR → BPB); no hardcoded offsets.
- Scan the data region for directory clusters (first clusters start with `.`/`..`;
  continuation clusters start with a long-name entry), collect every `Rec*` entry,
  pair main+sub by the invariant `sub_start == main_start + 4`. A long name cut at
  a cluster boundary fails its checksum; the entry keeps only its 8.3 name and is
  used only if that still starts with `REC`.
- Names come from untrusted disk data; anything that is not a plain file name is
  replaced by `RecM_cluster<N>.mp4`.
- For each pair, read the intact `moov` from the head clusters to get each stream's
  per-sample (offset, size) map, then a dynamic-programming (Viterbi) walk assigns
  each physical cluster to main or sub so that validated NAL headers are maximized,
  with a slack-zero tie-break on each file's final cluster.
- The walk may also **skip** a bounded number of clusters inside the region, to step
  over foreign clusters (zeros, directory clusters, stale data) that a later format
  interleaved between this recording and the next. Skips are chosen by positional
  evidence — a misplaced cluster shifts every later sample offset into NAL failures —
  never by inspecting cluster content (content is ambiguous on this card).
- Skip regions overlapping a surviving (newer) FAT chain — that data is overwritten.

## Verification & limits

- Verified: reconstructs 106/106 known chains byte-for-byte on a card whose live
  FAT still existed, without reading the FAT.
- A recording that ran past the end of the card loses its tail to the loop wrap; it
  is reported `truncated_end_of_card` rather than written with foreign bytes.
- Developed against 64 KiB clusters; the geometry is read from the image, but other
  cluster sizes are untested.
