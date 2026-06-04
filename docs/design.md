# Pure-Python atop Raw Reader Design

## Goal

Provide a small, self-contained Python reader for atop raw files that can be
sent to a host and executed as:

```sh
ssh host 'python3 - /var/log/atop/atop_YYYYMMDD' < script.py
```

The reader avoids `atop -R` subprocesses and repeated parsing when the same
process sample must be inspected from multiple perspectives.

## Scope

- Use only the Python standard library.
- Support raw files produced by atop versions 2.4 through 2.12.
- Decode explicit Linux 64-bit layouts independently of the local Python host
  architecture.
- Read every task stored in the process block, without filtering processes,
  threads, exited tasks, or inactive tasks.
- Expose commonly useful system, process, cgroup, and cgroup PID data.
- Expose an iterator API only. No CLI output or serialization is included.

Files from unsupported versions, incompatible architectures, and incomplete or
corrupt files fail with a descriptive exception.

## File Access

`AtopReader` opens a regular raw file read-only and maps it with `mmap`.
The raw header is validated using its magic number, version, raw header size,
raw record size, and process structure size.

`samples()` walks the file sequentially. For every raw record it calculates the
locations of the compressed system, process, cgroup, and cgroup PID blocks.
Blocks are decompressed independently and lazily when their API is used.

The mapping avoids Python read calls and makes skipping unwanted blocks cheap.
It does not avoid zlib decompression, which remains the main unavoidable cost.

## Version Handling

Each supported atop version has a declarative process layout containing:

- total `tstat` size;
- offsets and formats for the `gen`, `cpu`, `dsk`, `mem`, `net`, and `gpu`
  fields exposed by the reader.

Layouts are selected using both the raw header version and `tstatlen`. A
mismatch is rejected instead of guessing.

The reader normalizes fields into one stable Python-facing interface. Fields
that do not exist in an older version return a documented neutral value,
normally `0`, an empty string, or `None` where absence must be distinguishable
from a real zero.

## API

```python
with AtopReader(path) as reader:
    for sample in reader.samples():
        for task in sample.tasks():
            consume(task)
```

`Sample` exposes raw-record metadata including timestamp, interval, flags, and
task counts.

`Sample.tasks()` lazily decompresses its process block on first use. Repeated
calls iterate over the same decompressed bytes without decompressing again.

`Sample.system()` exposes scalar system views and iterators for CPUs, disks,
interfaces, NUMA nodes, NFS mounts, containers, GPUs, InfiniBand ports, and
LLCs.

`Sample.cgroups()` exposes cgroup metrics and PID lists for atop 2.11 and newer.
It returns an empty iterator when cgroup data is unavailable.

`Task` is a lightweight view over one `tstat` entry. It exposes normalized
grouped views:

```python
task.gen.pid
task.gen.cmdline
task.cpu.utime
task.dsk.rsz
task.mem.rmem
task.net.tcpsnd
task.gpu.memnow
```

Frequently used general fields are also available directly:

```python
task.pid
task.tgid
task.name
task.cmdline
task.isproc
task.state
task.wasinactive
```

Strings are decoded with UTF-8 and replacement for invalid bytes, after
removing trailing NUL bytes.

## Lifetime And Memory

Only one `Sample` may be active at a time. Advancing the samples iterator
invalidates the previous sample and all views obtained from it.

The current sample retains only blocks requested by the consumer. Repeated
iterations reuse those blocks. Advancing releases all decompressed blocks.

Using an invalidated sample or task raises a descriptive exception.

## Errors And Validation

The reader validates:

- atop magic number;
- supported version range;
- expected raw header and raw record sizes;
- expected `sstatlen` and `tstatlen` for the selected layouts;
- complete raw records and compressed blocks;
- decompressed system, process, cgroup, and PID-list sizes.

Malformed zlib data and invalid file boundaries are reported as reader-specific
exceptions with the sample offset.

## Testing

Tests generate small synthetic raw files from fixed binary fixtures for each
supported process layout. They verify:

- header and version validation;
- sample traversal and block offsets;
- one-time lazy process decompression;
- repeated task iteration;
- representative fields from every process subgroup;
- all task types remain visible;
- old sample and task invalidation;
- truncated and corrupt input rejection.

Where Linux atop binaries and fixtures are available, decoded representative
fields are compared against atop parseable output as an integration check.
