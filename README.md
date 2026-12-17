# cam-sd-recover

Recover security-camera recordings from a FAT32 SD card that was **reformatted** —
even by the camera itself — when a normal file-carver only gives you corrupt files.
Built and verified on **Reolink**, which records each event as an interleaved
main + sub MP4 pair.

[![Buy me a coffee](https://img.shields.io/badge/Buy%20me%20a%20coffee-buycoffee.to-orange.svg)](https://buycoffee.to/kcem)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)

## Why a normal recovery tool fails here

Many cameras record every event as a **pair** of MP4 files. On Reolink:

| file | stream | codec | typical |
| --- | --- | --- | --- |
| `RecM...mp4` | main | HEVC/H.265 | full resolution |
| `RecS...mp4` | sub  | H.264 | low resolution |

The two files are written **interleaved, cluster by cluster**, into one region of
the card. A generic carver (PhotoRec, etc.) assumes each file is contiguous, so it
glues clusters of the *other* stream into the middle of each file. The result has a
valid MP4 header and then decodes for about one second before falling apart.

When the card is reformatted, the camera often marks the partition type `0x83`
("Linux"), so your computer reports the card as **unreadable** — but the data is
still there.

## What this tool does

1. **Reads the FAT32 geometry** straight from the image (no hardcoded offsets).
2. **Finds surviving directory clusters** scattered across the card. A format wipes
   the main FAT and the root directory, but the per-day sub-directories usually
   survive — giving back every recording's **name, timestamp, exact size and start
   cluster**.
3. **Reconstructs each file's cluster chain without the FAT**, using a Viterbi/DP
   walk that assigns each physical cluster to the main or sub stream by validating
   it against that stream's own sample map (from the intact `moov` atom in the file
   head). This is the core trick: the lost FAT chain is rebuilt from the video
   structure itself.
4. **Reads any recording whose FAT chain survived straight from the FAT** — if the
   card was only partially formatted, or the camera kept recording afterwards, the
   newest recordings still have a valid chain and come back byte-perfect.
5. Writes clean, named files and sets each file's modification time from the FAT
   directory entry (stored UTC). Sub-streams go in `sub/`. A `_manifest.tsv`
   records every recovered pair and its status (`ok`, `live_fat`,
   `truncated_end_of_card`).

It is **read-only** with respect to the card. You always work on a `dd` image.

> **Verified on a real 32 GB card** that the camera had reformatted three times.
> Where the live FAT still existed, the walker reconstructed **106 / 106** known
> chains byte-for-byte *without reading the FAT*. Across all **2835** recovered
> recordings, **2780 main (HEVC) files decode with zero errors (98.1%)** and
> **2809 sub (H.264) files (99.1%)**; the 55 remaining main files are listed in
> the manifest for spot-checking. Seven recordings whose data had been physically
> overwritten after the format could not be recovered.

## Usage

**1. Image the card** (never run recovery on the live device):

```sh
# Linux
sudo dd if=/dev/sdX of=card.img bs=4M status=progress
# macOS (find the disk with `diskutil list`, use the raw device rdiskN)
sudo dd if=/dev/rdiskN of=card.img bs=4194304 status=progress
```

Stop using the card the moment recordings go missing — a camera records in a loop
and overwrites oldest-first, so end-of-card data survives longest.

**2. List what's recoverable:**

```sh
python3 cam_sd_recover.py card.img --list
```

**3. Recover everything** (end-of-card recordings first — best survival):

```sh
python3 cam_sd_recover.py card.img --out recovered --newest-first
```

Main files land in `recovered/`, sub-streams in `recovered/sub/`.

### Options

| flag | meaning |
| --- | --- |
| `-o, --out DIR` | output directory (default `./recovered`) |
| `--list` | list recordings, don't extract |
| `--newest-first` | highest start cluster first (end-of-card data) |
| `--limit N` | stop after N recordings |

## Requirements

Python 3.13+ and nothing else — pure standard library. To *play* the HEVC results,
use VLC, or any modern player; to validate in bulk, `ffmpeg`.

## Will it work on my card?

The tool has two independent halves:

- **FAT32 recovery (generic).** Reading the FAT32 geometry from the image, finding
  surviving directory clusters after a format, reading files whose FAT chain is
  intact (`live_fat`), and restoring timestamps — none of this is camera-specific.
  On any FAT32 card this part recovers the file list and every file whose chain
  survived.
- **Chain reconstruction when the FAT is gone (Reolink-specific).** The core trick
  — rebuilding a lost cluster chain from the video itself — relies on the Reolink
  layout: a `RecM`/`RecS` pair (`sub_start == main_start + 4`), the two streams
  interleaved in one region, and HEVC/H.264 NAL headers validated against the
  `moov` sample map.

So:

| Your situation | Works? |
| --- | --- |
| Any FAT32 card, FAT still intact | **Yes** — files read straight from the FAT |
| Reolink `RecM`/`RecS`, FAT wiped by a format | **Yes** — tested (this is what it's for) |
| Another dual-stream camera with the same MP4 pairing | Likely, with tweaks — **untested** |
| Single-stream camera, non-MP4 container, or exFAT | **No**, not without changes |

If you have a different dual-stream layout, the pairing rule and the NAL
validation are the two places to adapt — open an issue with a sample.

## Limitations

- Developed and tested against the Reolink `RecM`/`RecS` layout on FAT32 with
  64 KiB clusters. The geometry is read from the image rather than hardcoded, but
  other cluster sizes have not been tested.
- Recordings overwritten by newer data after the format are physically gone. The
  tool skips any region that collides with a surviving FAT chain.
- A recording that ran off the end of the card has its tail overwritten when the
  loop wraps; such a pair is reported as `truncated_end_of_card` in the manifest
  rather than written with foreign bytes.
- A small fraction of recordings whose region is heavily fragmented by later
  formats may still decode with errors; the manifest lets you spot-check with
  `ffmpeg`.

## How it works (for the curious)

A recording's region starts `MMMM SSSS` (four main clusters, four sub), then the
two streams interleave. For each candidate cluster the walker computes, from the
`moov` sample tables, where each video sample should begin; a correctly placed
cluster makes every sample start with a valid NAL length + header for its codec.
A dynamic-programming pass over states `(cluster_index, main_count)` finds the
assignment that validates the most samples, with a slack-zero tie-break for the
final cluster of each file.

## License

MIT — see [LICENSE](LICENSE).

---

100% free, 100% open source, 100% powered by coffee. If it saved your footage, a
coffee keeps the next tool brewing.

[☕ Buy me a coffee](https://buycoffee.to/kcem)
