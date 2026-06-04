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
_Collection = namedtuple("_Collection", "offset stride count fields")
_SystemLayout = namedtuple("_SystemLayout", "size offsets collections")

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

_CPU_FIELDS = {
    "nrcpu": (0, "q"), "devint": (8, "q"), "csw": (16, "q"),
    "nprocs": (24, "q"), "lavg1": (32, "f"), "lavg5": (36, "f"),
    "lavg15": (40, "f"),
}
_PERCPU_FIELDS = {
    "cpunr": (0, "i"), "stime": (8, "q"), "utime": (16, "q"),
    "ntime": (24, "q"), "itime": (32, "q"), "wtime": (40, "q"),
    "Itime": (48, "q"), "Stime": (56, "q"), "steal": (64, "q"),
    "guest": (72, "q"), "maxfreq": (80, "q"), "freqcnt": (88, "q"),
    "freqticks": (96, "q"), "instr": (104, "q"), "cycle": (112, "q"),
}
_MEM_COMMON = {
    name: (index * 8, "q") for index, name in enumerate((
        "physmem", "freemem", "buffermem", "slabmem", "cachemem",
        "cachedrt", "totswap", "freeswap", "pgscans", "pgsteal",
        "allocstall", "swouts", "swins",
    ))
}
_INTF_FIELDS = {
    "name": (0, "str", 16), "rbyte": (16, "q"), "rpack": (24, "q"),
    "rerrs": (32, "q"), "rdrop": (40, "q"), "rfifo": (48, "q"),
    "rframe": (56, "q"), "rcompr": (64, "q"), "rmultic": (72, "q"),
    "sbyte": (112, "q"), "spack": (120, "q"), "serrs": (128, "q"),
    "sdrop": (136, "q"), "sfifo": (144, "q"), "scollis": (152, "q"),
    "scarrier": (160, "q"), "scompr": (168, "q"), "type": (208, "char"),
    "speed": (216, "q"), "speedp": (224, "q"), "duplex": (232, "B"),
}
_DSK_FIELDS = {
    "name": (0, "str", 32), "nread": (32, "q"), "nrsect": (40, "q"),
    "nwrite": (48, "q"), "nwsect": (56, "q"), "io_ms": (64, "q"),
    "avque": (72, "q"),
}
_NFS_SERVER_FIELDS = {
    name: (index * 8, "q") for index, name in enumerate((
        "netcnt", "netudpcnt", "nettcpcnt", "nettcpcon", "rpccnt",
        "rpcbadfmt", "rpcbadaut", "rpcbadcln", "rpcread", "rpcwrite",
        "rchits", "rcmiss", "rcnoca", "nrbytes", "nwbytes",
    ))
}
_NFS_CLIENT_FIELDS = {
    name: (index * 8, "q") for index, name in enumerate((
        "rpccnt", "rpcretrans", "rpcautrefresh", "rpcread", "rpcwrite",
    ))
}
_NFS_MOUNT_FIELDS = {
    "mountdev": (0, "str", 128), "age": (128, "q"),
    "bytesread": (136, "q"), "byteswrite": (144, "q"),
    "bytesdread": (152, "q"), "bytesdwrite": (160, "q"),
    "bytestotread": (168, "q"), "bytestotwrite": (176, "q"),
    "pagesmread": (184, "q"), "pagesmwrite": (192, "q"),
}
_CONTAINER_FIELDS = {
    "ctid": (0, "q"), "numproc": (8, "q"), "system": (16, "q"),
    "user": (24, "q"), "nice": (32, "q"), "uptime": (40, "q"),
    "physpages": (48, "q"),
}
_GPU_FIELDS = {
    "taskstats": (0, "B"), "nrprocs": (1, "B"), "type": (2, "str", 13),
    "busid": (15, "str", 13), "gpunr": (28, "i"), "gpupercnow": (32, "i"),
    "mempercnow": (36, "i"), "memtotnow": (40, "q"),
    "memusenow": (48, "q"), "samples": (56, "q"), "gpuperccum": (64, "q"),
    "memperccum": (72, "q"), "memusecum": (80, "q"),
}
_IFB_FIELDS = {
    "ibname": (0, "str", 12), "portnr": (12, "h"), "lanes": (14, "h"),
    "rate": (16, "q"), "rcvb": (24, "q"), "sndb": (32, "q"),
    "rcvp": (40, "q"), "sndp": (48, "q"),
}
_PSI_FIELDS = {
    "present": (0, "B"),
    "cpusome_avg10": (4, "f"), "cpusome_avg60": (8, "f"),
    "cpusome_avg300": (12, "f"), "cpusome_total": (16, "q"),
    "memsome_avg10": (24, "f"), "memsome_avg60": (28, "f"),
    "memsome_avg300": (32, "f"), "memsome_total": (40, "q"),
    "memfull_avg10": (48, "f"), "memfull_avg60": (52, "f"),
    "memfull_avg300": (56, "f"), "memfull_total": (64, "q"),
    "iosome_avg10": (72, "f"), "iosome_avg60": (76, "f"),
    "iosome_avg300": (80, "f"), "iosome_total": (88, "q"),
    "iofull_avg10": (96, "f"), "iofull_avg60": (100, "f"),
    "iofull_avg300": (104, "f"), "iofull_total": (112, "q"),
}
_LLC_FIELDS = {
    "id": (0, "B"), "occupancy": (4, "f"), "mbm_local": (8, "q"),
    "mbm_total": (16, "q"),
}
_MEM_NUMA_FIELDS = {
    "numanr": (0, "i"), "frag": (4, "f"), "totmem": (8, "q"),
    "freemem": (16, "q"), "filepage": (24, "q"), "dirtymem": (32, "q"),
    "slabmem": (40, "q"), "slabreclaim": (48, "q"), "active": (56, "q"),
    "inactive": (64, "q"), "shmem": (72, "q"), "tothp": (80, "q"),
    "freehp": (88, "q"),
}
_CPU_NUMA_FIELDS = {
    "numanr": (0, "i"), "nrcpu": (8, "q"), "stime": (16, "q"),
    "utime": (24, "q"), "ntime": (32, "q"), "itime": (40, "q"),
    "wtime": (48, "q"), "Itime": (56, "q"), "Stime": (64, "q"),
    "steal": (72, "q"), "guest": (80, "q"),
}


def _system_layout(size, top, cpu_stride, dsk_stride, numa=None, ifb_stride=56):
    dsk_fields = dict(_DSK_FIELDS)
    if dsk_stride >= 112:
        dsk_fields.update({"ndisc": (80, "q"), "ndsect": (88, "q")})
    if dsk_stride >= 128:
        dsk_fields["inflight"] = (96, "q")
    offsets = {
        "cpu": (top["cpu"], _CPU_FIELDS),
        "mem": (top["mem"], _MEM_COMMON),
        "nfs_server": (top["nfs"], _NFS_SERVER_FIELDS),
        "nfs_client": (top["nfs"] + 184, _NFS_CLIENT_FIELDS),
        "psi": (top["psi"], _PSI_FIELDS),
    }
    collections = {
        "cpus": _Collection(top["cpu"] + 248 if cpu_stride == 168 else top["cpu"] + 216,
                            cpu_stride, (top["cpu"], "q"), _PERCPU_FIELDS),
        "disks": _Collection(top["dsk"] + 16, dsk_stride, (top["dsk"], "i"), dsk_fields),
        "md_devices": _Collection(top["dsk"] + (131088 if dsk_stride == 128 else 114704),
                                  dsk_stride, (top["dsk"] + 4, "i"), dsk_fields),
        "logical_volumes": _Collection(top["dsk"] + (163856 if dsk_stride == 128 else 143376),
                                       dsk_stride, (top["dsk"] + 8, "i"), dsk_fields),
        "interfaces": _Collection(top["intf"] + 8, 272, (top["intf"], "i"), _INTF_FIELDS),
        "nfs_mounts": _Collection(top["nfs"] + 296, 264, (top["nfs"] + 288, "i"),
                                  _NFS_MOUNT_FIELDS),
        "containers": _Collection(top["cfs"] + 8, 56, (top["cfs"], "i"),
                                  _CONTAINER_FIELDS),
        "gpus": _Collection(top["gpu"] + 8, 88, (top["gpu"], "i"), _GPU_FIELDS),
        "infiniband_ports": _Collection(top["ifb"] + 8, ifb_stride, (top["ifb"], "i"),
                                        _IFB_FIELDS),
    }
    if numa:
        collections.update({
            "memory_numa": _Collection(top["memnuma"] + 8, numa[0],
                                       (top["memnuma"], "q"), _MEM_NUMA_FIELDS),
            "cpu_numa": _Collection(top["cpunuma"] + 8, numa[1],
                                    (top["cpunuma"], "q"), _CPU_NUMA_FIELDS),
        })
    if "llc" in top:
        collections["llcs"] = _Collection(top["llc"] + 8, 24, (top["llc"], "i"),
                                          _LLC_FIELDS)
    return _SystemLayout(size, offsets, collections)


_SYSTEM_LAYOUTS = {}
for version in ((2, 4), (2, 5), (2, 6)):
    _SYSTEM_LAYOUTS[version] = _system_layout(716656, {
        "cpu": 0, "mem": 278744, "intf": 279928, "dsk": 314752,
        "nfs": 687504, "cfs": 704696, "psi": 711872, "gpu": 712000,
        "ifb": 714824,
    }, 136, 112)
_SYSTEM_LAYOUTS[(2, 7)] = _system_layout(954360, {
    "cpu": 0, "mem": 344312, "intf": 345584, "memnuma": 380408,
    "cpunuma": 470528, "dsk": 552456, "nfs": 925208, "cfs": 942400,
    "psi": 949576, "gpu": 949704, "ifb": 952528,
}, 168, 112, (88, 80))
for version in ((2, 8), (2, 9)):
    _SYSTEM_LAYOUTS[version] = _system_layout(1021960, {
        "cpu": 0, "mem": 344312, "intf": 345592, "memnuma": 380416,
        "cpunuma": 470536, "dsk": 560656, "nfs": 986656, "cfs": 1003848,
        "psi": 1011024, "gpu": 1011152, "ifb": 1013976, "llc": 1015776,
    }, 168, 128, (88, 88))
_SYSTEM_LAYOUTS[(2, 10)] = _system_layout(1030216, {
    "cpu": 0, "mem": 344312, "intf": 345656, "memnuma": 380480,
    "cpunuma": 478792, "dsk": 568912, "nfs": 994912, "cfs": 1012104,
    "psi": 1019280, "gpu": 1019408, "ifb": 1022232, "llc": 1024032,
}, 168, 128, (96, 88))
for version in ((2, 11), (2, 12)):
    _SYSTEM_LAYOUTS[version] = _system_layout(1064016, {
        "cpu": 0, "mem": 344312, "intf": 345664, "memnuma": 380488,
        "cpunuma": 495184, "dsk": 601688, "nfs": 1027688, "cfs": 1044880,
        "psi": 1052056, "gpu": 1052184, "ifb": 1055008, "llc": 1057832,
    }, 168, 128, (112, 104), 88)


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


def _read_spec(data, offset, spec, endian):
    kind = spec[1]
    if kind == "str":
        value = data[offset + spec[0]:offset + spec[0] + spec[2]].split(b"\0", 1)[0]
        return value.decode("utf-8", "replace")
    if kind == "char":
        value = data[offset + spec[0]]
        return chr(value) if value else ""
    return struct.unpack_from(endian + kind, data, offset + spec[0])[0]


class _DataView:
    __slots__ = ("_sample", "_data_name", "_offset", "_fields")

    def __init__(self, sample, data_name, offset, fields):
        self._sample = sample
        self._data_name = data_name
        self._offset = offset
        self._fields = fields

    def __getattr__(self, name):
        self._sample._check()
        try:
            spec = self._fields[name]
        except KeyError:
            raise AttributeError(name)
        return _read_spec(
            getattr(self._sample, self._data_name),
            self._offset,
            spec,
            self._sample._reader.endian,
        )


class _CpuView(_DataView):
    @property
    def all(self):
        self._sample._check()
        return _DataView(self._sample, "_system_data", self._offset + 80,
                         _PERCPU_FIELDS)


class System:
    __slots__ = ("_sample", "_layout")

    def __init__(self, sample):
        self._sample = sample
        self._layout = sample._reader.system_layout

    def __getattr__(self, name):
        self._sample._check()
        try:
            offset, fields = self._layout.offsets[name]
        except KeyError:
            raise AttributeError(name)
        view = _CpuView if name == "cpu" else _DataView
        return view(self._sample, "_system_data", offset, fields)

    def _collection(self, name):
        self._sample._check()
        collection = self._layout.collections.get(name)
        if collection is None:
            return iter(())
        count = _read_spec(
            self._sample._system_data, 0, collection.count,
            self._sample._reader.endian,
        )
        return (
            _DataView(self._sample, "_system_data",
                      collection.offset + index * collection.stride,
                      collection.fields)
            for index in range(max(0, count))
        )

    def cpus(self): return self._collection("cpus")
    def disks(self): return self._collection("disks")
    def md_devices(self): return self._collection("md_devices")
    def logical_volumes(self): return self._collection("logical_volumes")
    def interfaces(self): return self._collection("interfaces")
    def memory_numa(self): return self._collection("memory_numa")
    def cpu_numa(self): return self._collection("cpu_numa")
    def nfs_mounts(self): return self._collection("nfs_mounts")
    def containers(self): return self._collection("containers")
    def gpus(self): return self._collection("gpus")
    def infiniband_ports(self): return self._collection("infiniband_ports")
    def llcs(self): return self._collection("llcs")


_CGROUP_FIELDS = {
    "gen": {
        "structlen": (0, "i"), "sequence": (4, "i"), "parentseq": (8, "i"),
        "depth": (12, "i"), "nprocs": (16, "i"), "procsbelow": (20, "i"),
        "namelen": (24, "i"), "fullnamelen": (28, "i"), "namehash": (48, "q"),
    },
    "conf": {
        "cpuweight": (88, "i"), "cpumax": (92, "i"), "memmax": (96, "q"),
        "swpmax": (104, "q"), "dskweight": (112, "i"),
    },
    "cpu": {
        "utime": (176, "q"), "stime": (184, "q"), "somepres": (192, "q"),
        "fullpres": (200, "q"),
    },
    "mem": {
        "current": (248, "q"), "anon": (256, "q"), "file": (264, "q"),
        "kernel": (272, "q"), "shmem": (280, "q"), "somepres": (288, "q"),
        "fullpres": (296, "q"),
    },
    "dsk": {
        "rbytes": (344, "q"), "wbytes": (352, "q"), "rios": (360, "q"),
        "wios": (368, "q"), "somepres": (376, "q"), "fullpres": (384, "q"),
    },
}


class Cgroup:
    __slots__ = ("_sample", "_offset", "pids")

    def __init__(self, sample, offset, pids):
        self._sample = sample
        self._offset = offset
        self.pids = pids

    @property
    def name(self):
        self._sample._check()
        length = self.gen.namelen
        start = self._offset + self._sample._reader.cstatlen
        value = self._sample._cgroup_data[start:start + length]
        return value.decode("utf-8", "replace")

    def __getattr__(self, name):
        try:
            fields = _CGROUP_FIELDS[name]
        except KeyError:
            raise AttributeError(name)
        return _DataView(self._sample, "_cgroup_data", self._offset, fields)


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
        "_process_length", "_tasks_data", "_system_offset", "_system_length",
        "_system_data", "_cgroup_offset", "_cgroup_length", "_cgroup_orig_length",
        "_cgroup_data", "_pid_offset", "_pid_length", "_pid_data",
        "offset", "timestamp", "flags",
        "ncgroups", "interval", "ndeviat", "nactproc", "ntask", "totproc",
        "nexit", "noverflow", "ncgpids",
    )

    def __init__(self, reader, generation, offset, values, process_offset):
        self._reader = reader
        self._generation = generation
        self._layout = reader.layout
        self._system_offset = offset + RAW_RECORD_SIZE
        self._system_length = values[0]
        self._process_offset = process_offset
        self._process_length = values[1]
        self._cgroup_offset = process_offset + values[1]
        self._cgroup_length = values[14]
        self._cgroup_orig_length = values[15]
        self._pid_offset = self._cgroup_offset + values[14]
        self._pid_length = values[17]
        self._tasks_data = None
        self._system_data = None
        self._cgroup_data = None
        self._pid_data = None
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
        self.ncgpids = values[16]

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

    def _decompress(self, name, offset, length, expected):
        compressed = self._reader._map[offset:offset + length]
        try:
            data = zlib.decompress(compressed)
        except zlib.error as error:
            raise CorruptFileError(
                "invalid %s block at raw offset %d: %s" % (name, self.offset, error)
            ) from error
        if expected is not None and len(data) != expected:
            raise CorruptFileError(
                "%s block at raw offset %d expands to %d bytes, expected %d"
                % (name, self.offset, len(data), expected)
            )
        return data

    def system(self):
        self._check()
        if self._system_data is None:
            self._system_data = self._decompress(
                "system", self._system_offset, self._system_length,
                self._reader.system_layout.size,
            )
        return System(self)

    def cgroups(self):
        self._check()
        if self._reader.version < (2, 11) or not self._cgroup_length or not self.ncgroups:
            return iter(())
        if self._cgroup_data is None:
            self._cgroup_data = self._decompress(
                "cgroup", self._cgroup_offset, self._cgroup_length,
                self._cgroup_orig_length,
            )
            self._pid_data = self._decompress(
                "cgroup pid", self._pid_offset, self._pid_length,
                self.ncgpids * 4,
            )
        offset = 0
        pid_index = 0
        result = []
        for _ in range(self.ncgroups):
            structlen = struct.unpack_from(self._reader.endian + "i",
                                           self._cgroup_data, offset)[0]
            nprocs = struct.unpack_from(self._reader.endian + "i",
                                        self._cgroup_data, offset + 16)[0]
            if structlen < self._reader.cstatlen or offset + structlen > len(self._cgroup_data):
                raise CorruptFileError("invalid cgroup structure at raw offset %d" % self.offset)
            pids = struct.unpack_from(
                self._reader.endian + "i" * nprocs,
                self._pid_data, pid_index * 4,
            ) if nprocs else ()
            result.append(Cgroup(self, offset, pids))
            pid_index += nprocs
            offset += structlen
        if offset != len(self._cgroup_data) or pid_index != self.ncgpids:
            raise CorruptFileError("inconsistent cgroup block at raw offset %d" % self.offset)
        return iter(result)


class AtopReader:
    def __init__(self, path):
        self.path = os.fspath(path)
        self._file = None
        self._map = None
        self._generation = 0
        self.version = None
        self.layout = None
        self.system_layout = None
        self.cstatlen = None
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
            self._active_sample._system_data = None
            self._active_sample._cgroup_data = None
            self._active_sample._pid_data = None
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
        sstatlen, tstatlen = struct.unpack_from(self.endian + "II", self._map, 28)
        layout = _LAYOUTS[version]
        if tstatlen != layout.size:
            raise UnsupportedFormatError(
                "atop %d.%d tstat size %d is incompatible; expected %d"
                % (version[0], version[1], tstatlen, layout.size)
            )
        system_layout = _SYSTEM_LAYOUTS[version]
        if sstatlen != system_layout.size:
            raise UnsupportedFormatError(
                "atop %d.%d sstat size %d is incompatible; expected %d"
                % (version[0], version[1], sstatlen, system_layout.size)
            )
        self.version = version
        self.layout = layout
        self.system_layout = system_layout
        self.cstatlen = struct.unpack_from(self.endian + "i", self._map, 456)[0]
        if version >= (2, 11) and self.cstatlen != 432:
            raise UnsupportedFormatError(
                "atop %d.%d cstat size %d is incompatible; expected 432"
                % (version[0], version[1], self.cstatlen)
            )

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
