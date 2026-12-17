"""Behaviour tests on synthetic bytes. Run: python -m unittest test_cam_sd_recover"""
import struct
import unittest

import cam_sd_recover as R


def box(kind: bytes, payload: bytes) -> bytes:
    return struct.pack(">I", 8 + len(payload)) + kind + payload


def full(kind: bytes, payload: bytes) -> bytes:  # "full box": version/flags first
    return box(kind, b"\0\0\0\0" + payload)


def moov(fmt=b"hvc1", sizes=(100, 200, 300), chunk_offsets=(1000,), stsz_count=None):
    stsd = full(b"stsd", struct.pack(">I", 1) + struct.pack(">I", 16) + fmt + b"\0" * 8)
    count = len(sizes) if stsz_count is None else stsz_count
    stsz = full(b"stsz", struct.pack(">II", 0, count) + b"".join(struct.pack(">I", s) for s in sizes))
    stco = full(b"stco", struct.pack(">I", len(chunk_offsets))
                + b"".join(struct.pack(">I", o) for o in chunk_offsets))
    stsc = full(b"stsc", struct.pack(">I", 1) + struct.pack(">III", 1, len(sizes), 1))
    stbl = box(b"stbl", stsd + stsz + stco + stsc)
    return box(b"moov", box(b"trak", box(b"mdia", box(b"minf", stbl))))


def short_entry(name11: bytes, cluster=100, size=5000) -> bytes:
    e = bytearray(32)
    e[0:11] = name11
    e[11] = 0x20
    e[20:22] = struct.pack("<H", cluster >> 16)
    e[26:28] = struct.pack("<H", cluster & 0xFFFF)
    e[28:32] = struct.pack("<I", size)
    return bytes(e)


def lfn_entries(name: str, short11: bytes) -> bytes:
    """Long-name entries for `name`, stored last chunk first, as on disk."""
    chk = R._lfn_checksum(short11)
    units = name.encode("utf-16-le")
    chunks = [units[i:i + 26] for i in range(0, len(units), 26)]
    out = []
    for n, c in enumerate(chunks, 1):
        c = (c + b"\0\0" + b"\xff" * 26)[:26] if len(c) < 26 else c
        e = bytearray(32)
        e[0] = n | (0x40 if n == len(chunks) else 0)
        e[1:11], e[11], e[13] = c[0:10], 0x0F, chk
        e[14:26], e[28:32] = c[10:22], c[22:26]
        out.append(bytes(e))
    return b"".join(reversed(out))


NAME = "RecM02_20251119_171432_171447_9B1E822_F80E1.mp4"
SHORT = b"RECM02~1MP4"


class MoovParsing(unittest.TestCase):
    def test_codec_and_sample_offsets_come_from_the_moov(self):
        codec, samples = R.video_sample_map(moov(b"avc1"))
        self.assertEqual(codec, "h264")
        self.assertEqual(samples, [(1000, 100), (1100, 200), (1300, 300)])

    def test_sample_count_larger_than_its_table_is_rejected_not_raised(self):
        self.assertIsNone(R.video_sample_map(moov(stsz_count=0xFFFFFFFF)))

    def test_moov_cut_short_by_the_buffer_is_rejected_not_raised(self):
        data = moov()
        for cut in range(8, len(data), 7):
            self.assertIsNone(R.video_sample_map(data[:cut]))

    def test_unknown_video_codec_is_not_guessed(self):
        self.assertIsNone(R.video_sample_map(moov(b"mp4v")))


class DirectoryParsing(unittest.TestCase):
    def test_complete_long_name_is_used(self):
        [e] = R._parse_dir_bytes(lfn_entries(NAME, SHORT) + short_entry(SHORT))
        self.assertEqual((e.name, e.has_lfn), (NAME, True))

    def test_long_name_with_wrong_checksum_falls_back_to_8_3(self):
        [e] = R._parse_dir_bytes(lfn_entries(NAME, b"OTHERNAMEXX") + short_entry(SHORT))
        self.assertEqual((e.name, e.has_lfn), ("RECM02~1.MP4", False))

    def test_long_name_cut_at_a_cluster_boundary_falls_back_to_8_3(self):
        # a continuation cluster that starts after the first (0x40) chunk
        tail = lfn_entries(NAME, SHORT)[32:]
        [e] = R._parse_dir_bytes(tail + short_entry(SHORT))
        self.assertEqual(e.name, "RECM02~1.MP4")
        self.assertTrue(R.is_dir_continuation(tail, 1000))

    def test_continuation_starting_with_8_3_or_deleted_entries_is_found(self):
        entry = lfn_entries(NAME, SHORT) + short_entry(SHORT)
        self.assertTrue(R.is_dir_continuation(short_entry(SHORT) + entry, 1000))
        self.assertTrue(R.is_dir_continuation(b"\xe5" + b"\0" * 31 + entry, 1000))

    def test_ordinary_data_is_not_a_directory_continuation(self):
        self.assertFalse(R.is_dir_continuation(moov(), 1000))
        self.assertFalse(R.is_dir_continuation(b"\0" * 64, 1000))
        self.assertFalse(R.is_dir_continuation(b"\xe5" * 64, 1000))


class OutputNames(unittest.TestCase):
    def test_names_that_leave_the_output_directory_are_replaced(self):
        for bad in ("Recordings/../../.bashrc", "Rec\\x.mp4", "..", "Rec\0x", "Rec\tx.mp4",
                    "Rec" + "x" * 300):
            self.assertEqual(R.safe_name(bad, "fallback.mp4"), "fallback.mp4", bad)

    def test_plain_names_are_kept(self):
        self.assertEqual(R.safe_name(NAME, "fallback.mp4"), NAME)


if __name__ == "__main__":
    unittest.main()
