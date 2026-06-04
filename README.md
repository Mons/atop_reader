# atop_reader

Small, dependency-free Python reader for process data stored in atop raw files.

It reads the raw file directly, skips system and cgroup blocks, and decompresses
each process block only once. The same task data can then be inspected in CPU,
memory, disk, network, GPU, and generic process views without invoking
`atop -R` repeatedly.

## Supported Formats

- atop versions 2.4 through 2.12
- Linux 64-bit raw files
- little-endian and big-endian files
- Python 3 standard library only

The reader uses explicit Linux layouts, so an x86_64 atop file can be analyzed
on another architecture such as Apple Silicon.

## Usage

```python
from atop_reader import AtopReader

with AtopReader("/var/log/atop/atop_20260604") as reader:
    for sample in reader.samples():
        print(sample.timestamp, sample.interval, sample.ndeviat)

        for task in sample.tasks():
            print(
                task.pid,
                task.name,
                task.cpu.utime,
                task.mem.rmem,
                task.dsk.rsz,
            )
```

Every task stored by atop is returned. Consumers can filter processes, threads,
exited tasks, and inactive tasks:

```python
processes = (task for task in sample.tasks() if task.isproc == 1)
threads = (task for task in sample.tasks() if task.isproc == 0)
exited = (task for task in sample.tasks() if task.state == "E")
active = (task for task in sample.tasks() if not task.wasinactive)
```

`sample.tasks()` can be called repeatedly. The compressed process block is
decompressed only on the first call:

```python
top_cpu = sorted(sample.tasks(), key=lambda task: task.cpu.utime, reverse=True)
top_mem = sorted(sample.tasks(), key=lambda task: task.mem.rmem, reverse=True)
top_disk = sorted(sample.tasks(), key=lambda task: task.dsk.rsz, reverse=True)
```

Only one sample remains active. Advancing `reader.samples()` invalidates task
views from the previous sample and releases its decompressed process block.

## Available Views

Task fields are grouped by their atop `tstat` substructure:

```python
task.gen.pid
task.cpu.utime
task.dsk.rsz
task.mem.rmem
task.net.tcpsnd
task.gpu.memnow
```

Common general fields are also available directly:

```python
task.pid
task.tgid
task.ppid
task.name
task.cmdline
task.isproc
task.state
task.wasinactive
```

Fields absent from an older atop version return `None`.

## Inline SSH Usage

Append analysis code to `atop_reader.py` and pipe the combined script to the
remote host:

```sh
{
    cat atop_reader.py
    cat analysis.py
} | ssh host 'python3 - /var/log/atop/atop_20260604'
```

Example `analysis.py`:

```python
import sys

with AtopReader(sys.argv[1]) as reader:
    for sample in reader.samples():
        total_read = sum(task.dsk.rsz for task in sample.tasks())
        print(sample.timestamp, total_read)
```

## Testing

Run from this directory:

```sh
python3 -m unittest discover -s tests -v
python3 -m py_compile atop_reader.py tests/test_atop_reader.py
```

The tests cover all supported atop versions, both byte orders, lifecycle
behavior, and corrupt/truncated files. See [docs/design.md](docs/design.md) for
the format and API design.
