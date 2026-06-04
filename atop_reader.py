"""Small pure-Python reader for process blocks in atop 2.4-2.12 raw files."""

import mmap
import os
import struct
import zlib
from collections import namedtuple


MAGIC = 0xFEEDBEEF
RAW_HEADER_SIZE = 480
RAW_RECORD_SIZE = 96


class AtopReaderError(Exception):
    pass


class UnsupportedFormatError(AtopReaderError):
    pass


class CorruptFileError(AtopReaderError):
    pass


class InvalidatedError(AtopReaderError):
    pass


_Field = namedtuple("_Field", "offset kind size count")
_Group = namedtuple("_Group", "offset size fields")
_Layout = namedtuple("_Layout", "size groups")

_KINDS = {
    "char": (1, 1),
    "B": (1, 1),
    "h": (2, 2),
    "i": (4, 4),
    "I": (4, 4),
    "q": (8, 8),
}


def _align(value, alignment):
    return (value + alignment - 1) & -alignment


def _make_group(fields):
    offset = 0
    maximum_alignment = 1
    result = {}
    for name, kind, count in fields:
        if kind == "str":
            size = 1
            alignment = 1
        else:
            size, alignment = _KINDS[kind]
        offset = _align(offset, alignment)
        result[name] = _Field(offset, kind, count if kind == "str" else size, count)
        offset += size * count
        maximum_alignment = max(maximum_alignment, alignment)
    return _align(offset, maximum_alignment), maximum_alignment, result


def _make_layout(groups):
    offset = 0
    maximum_alignment = 1
    result = {}
    for name, fields in groups:
        size, alignment, field_map = _make_group(fields)
        offset = _align(offset, alignment)
        result[name] = _Group(offset, size, field_map)
        offset += size
        maximum_alignment = max(maximum_alignment, alignment)
    return _Layout(_align(offset, maximum_alignment), result)


def _ints(*names):
    return [(name, "i", 1) for name in names]


def _counts(*names):
    return [(name, "q", 1) for name in names]


def _future(kind, count):
    return [("_future", kind, count)]


_GEN_BASE = (
    _ints("tgid", "pid", "ppid", "ruid", "euid", "suid", "fsuid",
          "rgid", "egid", "sgid", "fsgid", "nthr")
    + [("name", "str", 16), ("isproc", "B", 1), ("state", "char", 1)]
    + _ints("excode")
    + _counts("btime", "elaps")
    + [("cmdline", "str", 256)]
)

_GEN_24 = (
    _GEN_BASE
    + _ints("nthrslpi", "nthrslpu", "nthrrun", "ctid", "vpid", "wasinactive")
    + [("container", "str", 16)]
)
_GEN_28 = _GEN_24 + [("cgpath", "str", 64)]
_GEN_210 = (
    _GEN_BASE
    + _ints("nthrslpi", "nthrslpu", "nthrrun", "nthridle",
            "ctid", "vpid", "wasinactive")
    + [("utsname", "str", 16), ("cgpath", "str", 64)]
)
_GEN_211 = (
    _GEN_BASE
    + _ints("nthrslpi", "nthrslpu", "nthrrun", "nthridle",
            "ctid", "vpid", "wasinactive")
    + [("utsname", "str", 16)]
    + _ints("cgroupix")
    + _future("i", 4)
)

_CPU_BASE = (
    _counts("utime", "stime")
    + _ints("nice", "prio", "rtprio", "policy", "curcpu", "sleepavg")
)
_CPU_24 = _CPU_BASE + _future("i", 4) + _future("q", 4)
_CPU_26 = (
    _CPU_BASE + _future("i", 4) + [("wchan", "str", 16)]
    + _counts("rundelay") + _future("q", 1)
)
_CPU_28 = (
    _CPU_BASE + _ints("cgcpuweight", "cgcpumax", "cgcpumaxr")
    + _future("i", 3) + [("wchan", "str", 16)]
    + _counts("rundelay", "blkdelay") + _future("q", 3)
)
_CPU_210 = (
    _CPU_BASE + _ints("cgcpuweight", "cgcpumax", "cgcpumaxr")
    + _future("i", 3) + [("wchan", "str", 16)]
    + _counts("rundelay", "blkdelay", "nvcsw", "nivcsw") + _future("q", 3)
)
_CPU_211 = (
    _CPU_BASE + _future("i", 6) + [("wchan", "str", 16)]
    + _counts("rundelay", "blkdelay", "nvcsw", "nivcsw") + _future("q", 3)
)

_DSK = _counts("rio", "rsz", "wio", "wsz", "cwsz") + _future("q", 4)
_MEM_BASE = _counts(
    "minflt", "majflt", "vexec", "vmem", "rmem", "pmem", "vgrow",
    "rgrow", "vdata", "vstack", "vlibs", "vswap",
)
_MEM_24 = _MEM_BASE + _future("q", 4)
_MEM_26 = _MEM_BASE + _counts("vlock") + _future("q", 3)
_MEM_28 = (
    _MEM_BASE + _counts("vlock", "cgmemmax", "cgmemmaxr", "cgswpmax",
                        "cgswpmaxr") + _future("q", 3)
)
_MEM_211 = _MEM_BASE + _counts("vlock") + _future("q", 7)
_NET = _counts(
    "tcpsnd", "tcpssz", "tcprcv", "tcprsz", "udpsnd", "udpssz",
    "udprcv", "udprsz", "avail1", "avail2",
) + _future("q", 4)
_GPU_24 = (
    [("state", "char", 1), ("_byte_future", "char", 3), ("nrgpus", "h", 1)]
    + _ints("gpulist", "gpubusy", "membusy")
    + _counts("timems", "memnow", "memcum", "sample")
)
_GPU_211 = _GPU_24 + _future("q", 3)


def _layout(gen, cpu, mem, gpu):
    return _make_layout((
        ("gen", gen), ("cpu", cpu), ("dsk", _DSK),
        ("mem", mem), ("net", _NET), ("gpu", gpu),
    ))


_LAYOUTS = {
    (2, 4): _layout(_GEN_24, _CPU_24, _MEM_24, _GPU_24),
    (2, 5): _layout(_GEN_24, _CPU_24, _MEM_24, _GPU_24),
    (2, 6): _layout(_GEN_24, _CPU_26, _MEM_26, _GPU_24),
    (2, 7): _layout(_GEN_24, _CPU_26, _MEM_26, _GPU_24),
    (2, 8): _layout(_GEN_28, _CPU_28, _MEM_28, _GPU_24),
    (2, 9): _layout(_GEN_28, _CPU_28, _MEM_28, _GPU_24),
    (2, 10): _layout(_GEN_210, _CPU_210, _MEM_28, _GPU_24),
    (2, 11): _layout(_GEN_211, _CPU_211, _MEM_211, _GPU_211),
    (2, 12): _layout(_GEN_211, _CPU_211, _MEM_211, _GPU_211),
}
_ALL_GROUP_FIELDS = {
    group: set().union(*(
        set(layout.groups[group].fields) for layout in _LAYOUTS.values()
    ))
    for group in ("gen", "cpu", "dsk", "mem", "net", "gpu")
}


def _read_field(data, offset, field, endian):
    offset += field.offset
    if field.kind == "str":
        value = data[offset:offset + field.size].split(b"\0", 1)[0]
        return value.decode("utf-8", "replace")
    if field.kind == "char":
        value = data[offset]
        return chr(value) if value else ""
    fmt = endian + field.kind * field.count
    value = struct.unpack_from(fmt, data, offset)
    return value[0] if field.count == 1 else value


class _GroupView:
    __slots__ = ("_task", "_group")

    def __init__(self, task, group):
        self._task = task
        self._group = group

    def __getattr__(self, name):
        self._task._check()
        group = self._task._layout.groups[self._group]
        try:
            field = group.fields[name]
        except KeyError:
            if name in _ALL_GROUP_FIELDS[self._group]:
                return None
            raise AttributeError(name)
        return _read_field(
            self._task._sample._tasks_data,
            self._task._offset + group.offset,
            field,
            self._task._sample._reader.endian,
        )


class Task:
    __slots__ = ("_sample", "_layout", "_offset")

    def __init__(self, sample, offset):
        self._sample = sample
        self._layout = sample._layout
        self._offset = offset

    def _check(self):
        self._sample._check()

    def __getattr__(self, name):
        if name in self._layout.groups:
            return _GroupView(self, name)
        if name in _ALL_GROUP_FIELDS["gen"]:
            return getattr(_GroupView(self, "gen"), name)
        raise AttributeError(name)


class Sample:
    __slots__ = (
        "_reader", "_generation", "_layout", "_process_offset",
        "_process_length", "_tasks_data", "offset", "timestamp", "flags",
        "ncgroups", "interval", "ndeviat", "nactproc", "ntask", "totproc",
        "nexit", "noverflow",
    )

    def __init__(self, reader, generation, offset, values, process_offset):
        self._reader = reader
        self._generation = generation
        self._layout = reader.layout
        self._process_offset = process_offset
        self._process_length = values[1]
        self._tasks_data = None
        self.offset = offset
        self.timestamp = values[19]
        self.flags = values[20]
        self.ncgroups = values[21]
        self.interval = values[2]
        self.ndeviat = values[3]
        self.nactproc = values[4]
        self.ntask = values[5]
        self.totproc = values[6]
        self.nexit = values[11]
        self.noverflow = values[12]

    def _check(self):
        if self._reader._generation != self._generation:
            raise InvalidatedError("sample was invalidated by advancing reader")

    def tasks(self):
        self._check()
        if self._tasks_data is None:
            compressed = self._reader._map[
                self._process_offset:self._process_offset + self._process_length
            ]
            try:
                data = zlib.decompress(compressed)
            except zlib.error as error:
                raise CorruptFileError(
                    "invalid process block at raw offset %d: %s"
                    % (self.offset, error)
                ) from error
            expected = self._layout.size * self.ndeviat
            if len(data) != expected:
                raise CorruptFileError(
                    "process block at raw offset %d expands to %d bytes, expected %d"
                    % (self.offset, len(data), expected)
                )
            self._tasks_data = data
        return (
            Task(self, index * self._layout.size)
            for index in range(self.ndeviat)
        )


class AtopReader:
    def __init__(self, path):
        self.path = os.fspath(path)
        self._file = None
        self._map = None
        self._generation = 0
        self.version = None
        self.layout = None
        self.endian = None
        self._active_sample = None

    def __enter__(self):
        self._file = open(self.path, "rb")
        try:
            if os.fstat(self._file.fileno()).st_size < RAW_HEADER_SIZE:
                raise CorruptFileError("file is shorter than atop raw header")
            self._map = mmap.mmap(self._file.fileno(), 0, access=mmap.ACCESS_READ)
            self._read_header()
        except Exception:
            self.close()
            raise
        return self

    def __exit__(self, exc_type, exc_value, traceback):
        self.close()

    def close(self):
        self._invalidate_active()
        if self._map is not None:
            self._map.close()
            self._map = None
        if self._file is not None:
            self._file.close()
            self._file = None

    def _invalidate_active(self):
        self._generation += 1
        if self._active_sample is not None:
            self._active_sample._tasks_data = None
            self._active_sample = None

    def _read_header(self):
        if len(self._map) < RAW_HEADER_SIZE:
            raise CorruptFileError("file is shorter than atop raw header")
        if struct.unpack_from("<I", self._map, 0)[0] == MAGIC:
            self.endian = "<"
        elif struct.unpack_from(">I", self._map, 0)[0] == MAGIC:
            self.endian = ">"
        else:
            raise UnsupportedFormatError("wrong atop raw magic number")
        aversion = struct.unpack_from(self.endian + "H", self._map, 4)[0]
        rawheadlen, rawreclen = struct.unpack_from(self.endian + "HH", self._map, 10)
        version = ((aversion >> 8) & 0x7F, aversion & 0xFF)
        if version not in _LAYOUTS:
            raise UnsupportedFormatError(
                "unsupported atop version %d.%d" % version
            )
        if rawheadlen != RAW_HEADER_SIZE or rawreclen != RAW_RECORD_SIZE:
            raise UnsupportedFormatError(
                "raw header/record sizes are incompatible with Linux 64-bit ABI"
            )
        tstatlen = struct.unpack_from(self.endian + "I", self._map, 32)[0]
        layout = _LAYOUTS[version]
        if tstatlen != layout.size:
            raise UnsupportedFormatError(
                "atop %d.%d tstat size %d is incompatible; expected %d"
                % (version[0], version[1], tstatlen, layout.size)
            )
        self.version = version
        self.layout = layout

    def samples(self):
        if self._map is None:
            raise AtopReaderError("reader is not open")
        offset = RAW_HEADER_SIZE
        while offset < len(self._map):
            self._invalidate_active()
            if len(self._map) - offset < RAW_RECORD_SIZE:
                raise CorruptFileError("incomplete raw record at offset %d" % offset)
            timestamp, flags, ncgroups = struct.unpack_from(
                self.endian + "qHH", self._map, offset
            )
            values = struct.unpack_from(
                self.endian + "I" * 19, self._map, offset + 16
            )
            block_length = values[0] + values[1] + values[14] + values[17]
            end = offset + RAW_RECORD_SIZE + block_length
            if end > len(self._map):
                raise CorruptFileError("incomplete sample at offset %d" % offset)
            process_offset = offset + RAW_RECORD_SIZE + values[0]
            combined = values + (timestamp, flags, ncgroups)
            sample = Sample(self, self._generation, offset, combined, process_offset)
            self._active_sample = sample
            yield sample
            offset = end
        self._invalidate_active()
