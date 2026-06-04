import os
import struct
import sys
import tempfile
import unittest
import zlib

sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))

import atop_reader


def _put(layout, buf, group, field, value, endian="<"):
    spec = layout.groups[group].fields[field]
    offset = layout.groups[group].offset + spec.offset
    if spec.kind == "str":
        value = value.encode()[:spec.size]
        buf[offset:offset + spec.size] = value.ljust(spec.size, b"\0")
    elif spec.kind == "char":
        struct.pack_into(endian + "B", buf, offset, ord(value) if isinstance(value, str) else value)
    else:
        struct.pack_into(endian + spec.kind, buf, offset, value)


def _raw_file(version=(2, 12), corrupt_process=False, endian="<"):
    layout = atop_reader._LAYOUTS[version]
    task = bytearray(layout.size)
    values = {
        ("gen", "tgid"): 41,
        ("gen", "pid"): 42,
        ("gen", "ppid"): 1,
        ("gen", "name"): "worker",
        ("gen", "cmdline"): "python3 worker.py",
        ("gen", "isproc"): 1,
        ("gen", "state"): "R",
        ("gen", "wasinactive"): 0,
        ("cpu", "utime"): 101,
        ("cpu", "stime"): 102,
        ("dsk", "rio"): 201,
        ("dsk", "rsz"): 202,
        ("mem", "vmem"): 301,
        ("mem", "rmem"): 302,
        ("net", "tcpsnd"): 401,
        ("gpu", "memnow"): 501,
    }
    for key, value in values.items():
        _put(layout, task, *key, value, endian=endian)

    scomp = zlib.compress(bytes(atop_reader._SYSTEM_LAYOUTS[version].size))
    pcomp = b"not zlib" if corrupt_process else zlib.compress(task)
    header = bytearray(atop_reader.RAW_HEADER_SIZE)
    struct.pack_into(endian + "I", header, 0, atop_reader.MAGIC)
    struct.pack_into(endian + "H", header, 4, 0x8000 | version[0] << 8 | version[1])
    struct.pack_into(endian + "H", header, 10, atop_reader.RAW_HEADER_SIZE)
    struct.pack_into(endian + "H", header, 12, atop_reader.RAW_RECORD_SIZE)
    struct.pack_into(endian + "I", header, 28, atop_reader._SYSTEM_LAYOUTS[version].size)
    struct.pack_into(endian + "I", header, 32, layout.size)
    if version >= (2, 11):
        struct.pack_into(endian + "i", header, 456, 432)

    record = bytearray(atop_reader.RAW_RECORD_SIZE)
    struct.pack_into(endian + "q", record, 0, 1_700_000_000)
    struct.pack_into(endian + "H", record, 8, 1)
    struct.pack_into(
        endian + "I" * 19,
        record,
        16,
        len(scomp),
        len(pcomp),
        600,
        1,
        1,
        1,
        1,
        1,
        0,
        0,
        0,
        0,
        0,
        0,
        0,
        0,
        0,
        0,
        0,
    )
    return bytes(header + record + scomp + pcomp)


class AtopReaderTest(unittest.TestCase):
    def write_raw(self, data):
        fd, path = tempfile.mkstemp()
        self.addCleanup(lambda: os.path.exists(path) and os.unlink(path))
        with os.fdopen(fd, "wb") as stream:
            stream.write(data)
        return path

    def test_reads_all_process_groups_and_reuses_process_block(self):
        path = self.write_raw(_raw_file())
        with atop_reader.AtopReader(path) as reader:
            sample = next(reader.samples())
            first = next(sample.tasks())
            second = next(sample.tasks())

            self.assertEqual((sample.timestamp, sample.interval, sample.ndeviat),
                             (1_700_000_000, 600, 1))
            self.assertEqual((first.pid, first.tgid, first.name, first.cmdline),
                             (42, 41, "worker", "python3 worker.py"))
            self.assertEqual(first.isproc, 1)
            self.assertEqual((first.cpu.utime, first.cpu.stime), (101, 102))
            self.assertEqual((first.dsk.rio, first.dsk.rsz), (201, 202))
            self.assertEqual((first.mem.vmem, first.mem.rmem), (301, 302))
            self.assertEqual(first.net.tcpsnd, 401)
            self.assertEqual(first.gpu.memnow, 501)
            self.assertEqual(second.pid, 42)
            self.assertIs(sample._tasks_data, sample._tasks_data)

    def test_supports_every_target_version(self):
        for minor in range(4, 13):
            with self.subTest(version=minor):
                path = self.write_raw(_raw_file((2, minor)))
                with atop_reader.AtopReader(path) as reader:
                    sample = next(reader.samples())
                    self.assertEqual(next(sample.tasks()).pid, 42)
                    self.assertEqual(sample.system().cpu.nrcpu, 0)
                    self.assertEqual(list(sample.cgroups()), [])

    def test_reads_big_endian_64_bit_file(self):
        path = self.write_raw(_raw_file(endian=">"))
        with atop_reader.AtopReader(path) as reader:
            task = next(next(reader.samples()).tasks())
            self.assertEqual((task.pid, task.cpu.utime), (42, 101))

    def test_layout_sizes_and_representative_offsets_match_c_structures(self):
        expected = {
            (2, 4): (840, 384, 472, 544, 784),
            (2, 5): (840, 384, 472, 544, 784),
            (2, 6): (840, 384, 472, 544, 784),
            (2, 7): (840, 384, 472, 544, 784),
            (2, 8): (968, 448, 568, 640, 912),
            (2, 9): (968, 448, 568, 640, 912),
            (2, 10): (992, 456, 592, 664, 936),
            (2, 11): (968, 408, 544, 616, 888),
            (2, 12): (968, 408, 544, 616, 888),
        }
        for version, values in expected.items():
            with self.subTest(version=version):
                layout = atop_reader._LAYOUTS[version]
                groups = layout.groups
                actual = (
                    layout.size,
                    groups["cpu"].offset,
                    groups["dsk"].offset,
                    groups["mem"].offset,
                    groups["gpu"].offset,
                )
                self.assertEqual(actual, values)

    def test_advancing_invalidates_previous_sample_and_task(self):
        raw = _raw_file()
        path = self.write_raw(raw + raw[atop_reader.RAW_HEADER_SIZE:])
        with atop_reader.AtopReader(path) as reader:
            samples = reader.samples()
            first_sample = next(samples)
            first_task = next(first_sample.tasks())
            next(samples)
            self.assertIsNone(first_sample._tasks_data)
            with self.assertRaises(atop_reader.InvalidatedError):
                first_sample.tasks()
            with self.assertRaises(atop_reader.InvalidatedError):
                _ = first_task.pid

    def test_missing_newer_field_is_none_but_unknown_field_raises(self):
        path = self.write_raw(_raw_file((2, 4)))
        with atop_reader.AtopReader(path) as reader:
            task = next(next(reader.samples()).tasks())
            self.assertIsNone(task.cpu.blkdelay)
            with self.assertRaises(AttributeError):
                _ = task.cpu.not_a_field

    def test_rejects_bad_process_zlib(self):
        path = self.write_raw(_raw_file(corrupt_process=True))
        with atop_reader.AtopReader(path) as reader:
            sample = next(reader.samples())
            with self.assertRaises(atop_reader.CorruptFileError):
                list(sample.tasks())

    def test_rejects_truncated_file(self):
        path = self.write_raw(_raw_file()[:-1])
        with atop_reader.AtopReader(path) as reader:
            with self.assertRaises(atop_reader.CorruptFileError):
                next(reader.samples())

    def test_rejects_empty_file_with_reader_error(self):
        path = self.write_raw(b"")
        with self.assertRaises(atop_reader.CorruptFileError):
            with atop_reader.AtopReader(path):
                pass

    def test_rejects_incompatible_tstat_size(self):
        raw = bytearray(_raw_file())
        struct.pack_into("<I", raw, 32, 123)
        path = self.write_raw(raw)
        with self.assertRaises(atop_reader.UnsupportedFormatError):
            with atop_reader.AtopReader(path):
                pass

    def test_cgroups_is_empty_when_block_is_absent(self):
        path = self.write_raw(_raw_file((2, 4)))
        with atop_reader.AtopReader(path) as reader:
            sample = next(reader.samples())
            self.assertEqual(list(sample.cgroups()), [])

    def test_real_file_exposes_system_and_cgroups(self):
        path = os.path.join(os.path.dirname(__file__), "..", "..", "atop_20260604")
        if not os.path.exists(path):
            self.skipTest("real atop fixture is not available")

        with atop_reader.AtopReader(path) as reader:
            sample = next(reader.samples())
            system = sample.system()
            cgroups = list(sample.cgroups())

            self.assertGreater(system.cpu.nrcpu, 0)
            self.assertGreaterEqual(system.cpu.all.utime, 0)
            self.assertGreater(system.mem.physmem, 0)
            self.assertEqual(len(list(system.cpus())), system.cpu.nrcpu)
            self.assertGreater(len(list(system.disks())), 0)
            self.assertGreater(len(list(system.interfaces())), 0)
            self.assertEqual(len(cgroups), sample.ncgroups)
            self.assertEqual(sum(len(cgroup.pids) for cgroup in cgroups),
                             sample.ncgpids)
            self.assertTrue(all(cgroup.name is not None for cgroup in cgroups))

    def test_advancing_releases_all_decompressed_blocks(self):
        path = os.path.join(os.path.dirname(__file__), "..", "..", "atop_20260604")
        if not os.path.exists(path):
            self.skipTest("real atop fixture is not available")
        with atop_reader.AtopReader(path) as reader:
            samples = reader.samples()
            sample = next(samples)
            system = sample.system()
            cgroup = next(sample.cgroups())
            next(samples)
            self.assertIsNone(sample._system_data)
            self.assertIsNone(sample._cgroup_data)
            self.assertIsNone(sample._pid_data)
            with self.assertRaises(atop_reader.InvalidatedError):
                _ = system.mem.physmem
            with self.assertRaises(atop_reader.InvalidatedError):
                _ = cgroup.name


if __name__ == "__main__":
    unittest.main()
