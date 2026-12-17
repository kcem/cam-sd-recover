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
   cluster**. A busy day's directory spans more than one cluster; the later
   clusters are found too. A long file name cut at a cluster boundary fails its
   checksum, so it is never used half-read. That entry then has only its 8.3
   name, which is usually a hash such as `RE90B5~8.MP4`, so it is skipped
   rather than paired under a guessed name.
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
   lists every pair found and its status:

   | status | meaning |
   | --- | --- |
   | `ok` | chain reconstructed and written |
   | `live_fat` | read straight from a surviving FAT chain |
   | `truncated_end_of_card` | written, but the tail ran off the end of the card |
   | `overwritten` | not written: newer data reused the region |
   | `no_moov` | not written: the file head holding the sample tables is unreadable |
   | `walk_failed` | not written: no consistent chain found |
   | `bad_size` | not written: the directory entry's size is impossible |
   | `error:<type>` | not written: unexpected error; the run carries on |

   Names from the card are untrusted. A name that is not a plain file name
   (path separators, control characters, over 250 bytes) is replaced by
   `RecM_cluster<N>.mp4`.

It is **read-only** with respect to the card. You always work on a `dd` image.

> **Verified on a real 32 GB card** that the camera had reformatted three times.
> Where the live FAT still existed, the walker reconstructed **106 / 106** known
> chains byte-for-byte *without reading the FAT*. Across all **2835** recovered
> recordings, **2780 main (HEVC) files decode with zero errors (98.1%)** and
> **2809 sub (H.264) files (99.1%)**; the other 55 main files decode with errors
> (find them with the `ffmpeg` check below). Seven recordings whose data had been
> physically overwritten after the format could not be recovered.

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

Main files land in `recovered/`, sub-streams in `recovered/sub/`. Running again
into the same directory replaces the earlier files and `_manifest.tsv`.

**4. Check the results.** A good file decodes with no output:

```sh
ffmpeg -v error -i recovered/RecM...mp4 -f null -
```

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

Tests use synthetic bytes, no card image: `python3 -m unittest test_cam_sd_recover`.

## Will it work on my card?

The tool has two independent halves:

- **FAT32 recovery (generic code, used for `Rec*` pairs).** Reading the FAT32
  geometry from the image, finding surviving directory clusters after a format,
  reading files whose FAT chain is intact (`live_fat`), and restoring timestamps
  are not camera-specific code. The tool still only extracts files it can pair as
  `RecM`/`RecS`; other files on the card are not written.
- **Chain reconstruction when the FAT is gone (Reolink-specific).** The core trick
  — rebuilding a lost cluster chain from the video itself — relies on the Reolink
  layout: a `RecM`/`RecS` pair (`sub_start == main_start + 4`), the two streams
  interleaved in one region, and NAL headers validated against the `moov` sample
  map. The codec of each stream (HEVC or H.264) is read from the file, so a
  camera that records its main stream in H.264 is handled too.

So:

| Your situation | Works? |
| --- | --- |
| Any FAT32 card, file system still intact | Use your OS or any FAT tool; this tool is not needed |
| Reolink `RecM`/`RecS`, FAT wiped by a format | **Yes** — tested (this is what it's for) |
| Reolink `RecM`/`RecS`, some FAT chains survived | **Yes** — those are read from the FAT (`live_fat`) |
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
A dynamic-programming pass over states `(cluster_index, main_count, skips_used)`
finds the assignment that validates the most samples, with a slack-zero tie-break
for the final cluster of each file. It keeps only two score rows and one byte of
back-pointer per state, so the DP state of even a long 4K recording takes
megabytes. The recording's own clusters are held in memory while it is rebuilt
(hundreds of MB for a long 4K pair).

## License

MIT — see [LICENSE](LICENSE).

---

100% free, 100% open source, 100% powered by coffee. If it saved your footage, a
coffee keeps the next tool brewing.

[☕ Buy me a coffee](https://buycoffee.to/kcem)
