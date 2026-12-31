# The defaults

Every service and `run_command` step gets these defaults without a setting. Where a default stands in a program's way, the service or step names what it needs. The [subreaper](privilege-drop.md) gets the system call filter.

## Capabilities and groups

[A service's user and group](service-user-and-group.md) states the capabilities and supplementary groups of each process. User 0 without a capability still owns the files of user 0, so it reads and writes them. It needs `CAP_DAC_READ_SEARCH` to read another user's private files, `CAP_DAC_OVERRIDE` to write them, `CAP_FOWNER` to change their mode or label, and `CAP_CHOWN` to give a file away.

## The system call filter

A process without an `allowed_system_calls` list runs under a default filter, which follows Podman's default profile. A call that it refuses fails with "Operation not permitted":

- [`init/default-filter.go`](../init/default-filter.go) lists the calls that it refuses, each with the capability that permits it, if any does.
- It refuses `personality` with a value other than 0, `PER_LINUX32`, `UNAME26`, the two combined, and the query 0xffffffff.
- It refuses `socket` of the family `AF_ALG` or `AF_VSOCK`, unless an `allowed_sockets` list names the sockets. The filter of an `allowed_system_calls` list keeps this refusal.

It answers "Function not implemented" for a call whose number is past 471, `rseq_slice_yield`.

## Executable mappings

A service without `outside_domains` also goes without new executable memory, whatever its command's linkage, and so does a statically linked step or helper: `mmap`, `mprotect`, and `pkey_mprotect` with `PROT_EXEC`, and `shmat` with `SHM_EXEC`, fail with "Operation not permitted". [Memory-deny-write-execute](init-start.md#writable-and-executable-memory) passes a file mapped twice, writable and then executable, such as a memory file of `memfd_create`, and this default closes that route. Under `proc_mem.force_override=always` or a build with `CONFIG_PROC_MEM_ALWAYS_FORCE`, a write to `/proc/<pid>/mem` passes both and changes a mapping that is executable and read-only (`fs/proc/base.c` and `security/Kconfig` of Linux 7.4, read 2026-12-29). A machine that relies on this default therefore sets `proc_mem.force_override=ptrace` or `never` on the kernel's command line. A kernel built with `CONFIG_PROC_MEM_FORCE_PTRACE` or `CONFIG_PROC_MEM_NO_FORCE` has the same effect. The kernel maps a static program whole, so the program itself asks for no such mapping. The programs that it executes inherit the refusal. A dynamically linked program maps libraries through a loader, so a service without `outside_domains` disables the default to run one, as its command or as a child. A dynamically linked step or helper keeps the mappings it makes.

## Other processes' limits

`prlimit64` with a process number other than 0 fails with "Operation not permitted", so a process reads and sets its own resource limits alone, by the number 0, which C libraries and Go pass. Without this default, a process changes the limits of every process of its user, PID 1 included for user 0, because Landlock and no-new-privileges leave the call open. A program that sets another process's limits, such as a container runtime, disables the default. The default holds beside an `allowed_system_calls` list and without the system call filter.

## Other processes' scheduling

`setpriority`, `ioprio_set`, `sched_setaffinity`, `sched_setscheduler`, `sched_setparam`, and `sched_setattr` reach the threads of the caller's cgroup alone. A call on the number 0, the caller, passes. The process group and user forms of `setpriority` and `ioprio_set` fail with "Operation not permitted". A call on another number goes to PID 1 through a seccomp user notification. PID 1 has the kernel make the call where the number, read in the caller's PID namespace, names a thread of the caller's cgroup, and answers "Operation not permitted" otherwise. So `pthread_setaffinity_np` and `pthread_setschedparam` work on the threads of the service.

A process without that notification reaches only the number 0 and the number of its command's first thread, which is the process's own. Its other threads and its children fail with "Operation not permitted". This holds for a `launch` without the init and for each process of an init that [drops its privileges](privilege-drop.md). It also holds for a `run_command` step without the cgroup `steps`, which takes cgroup2 and the metadata block. A process that already runs under a filter with a listener, such as a service of [the run mode](run.md) inside a service, is in the same position.

The kernel takes one filter with a listener in a chain. A process with that filter therefore installs none of its own, and its `seccomp` call that asks for one fails with "Device or resource busy". A program that does, such as a container runtime with a seccomp notifier, or that schedules another process, disables the default.

## Protected paths

In a process's mount namespace, the paths of the machine's kernel settings and `/sys`, with the filesystems below it, are read-only. The files that show the machine's memory, keys, firmware, and hardware are masked, a file by `/dev/null` and a directory by an empty one. [`init/protected-paths.go`](../init/protected-paths.go) lists both.

Under an SELinux policy, the domain of the init needs `mounton` on the types of these paths, and a container that runs the init needs to allow these mounts. A start fails where the kernel refuses one.

## Private devices

The process's `/dev` holds `null`, `zero`, `full`, `random`, `urandom`, `tty`, a `pts` and a `shm` of its own, and the links `fd`, `stdin`, `stdout`, `stderr`, and `ptmx`. `devices` lists more paths below `/dev`, such as `/dev/ptp0`, each of which appears under that path. A listed device that is missing at the start fails the start. A process with `read_paths`, `write_paths`, or `execute_paths` holds the devices that those lists and `devices` name. Each entry of `devices` permits it to read, write, and make `ioctl` requests on the device, or on the devices below a listed directory. A device that only a path list names permits the reads and writes of that list alone.

A mount that a process makes in its mount namespace ends with the process. The [subreaper](privilege-drop.md), and a process whose list names `CAP_SYS_ADMIN`, therefore keep the mount namespace of the init, with its `/proc`, `/sys`, and `/dev`: the latter could unmount them, and it mounts filesystems for the machine. A step that mounts a filesystem lists the capability.

## The metadata block

Each service, helper, and `run_command` step in the machine's network drops the packets that it sends to the instance metadata and credential addresses: `169.254.169.254`, `169.254.170.2`, `169.254.170.23`, `fd00:ec2::254`, `fd00:ec2::23`, and `fd20:ce::254`. [The program](packet-filter.md#denied-addresses-of-a-cgroup) passes DNS. A service that a `restricted_addresses` entry of the packet filter lists reaches that entry's address.

PID 1 attaches the program before each start to the cgroup of each service and helper in the machine's network, unless the service disables the block. The `run_command` steps run in the cgroup `steps`, which has the program too, where cgroup2 is mounted at `/sys/fs/cgroup`. A step that runs before that mount goes without the block, and PID 1 logs that it passed the block over for the step. A socket keeps the cgroup of the process that made it, so a service sends on each socket of its [`listen`](service-settings.md#the-sockets) list, and on each connection that it accepts from one, under the cgroup of PID 1. Before the first service, PID 1 therefore attaches the program to its own cgroup too, which also holds each process that a step left running, so those sockets have the block whatever the service's `disabled_defaults` hold. Inside a user namespace, where the kernel keeps BPF programs from loading, PID 1 logs before its first service that it passed the block over.

## Going without a default

`disabled_defaults`, a list of a service or a `run_command` step, names the defaults that it goes without:

- `system_call_filter` turns the default filter off.
- `protected_paths` keeps `/proc` and `/sys` as the init sees them.
- `private_devices` keeps the init's `/dev`.
- `metadata_block` lets the process reach the metadata addresses.
- `executable_mapping_block` lets the command make [executable mappings](#executable-mappings).
- `writable_executable_memory_block` lets the command make [writable and executable memory](init-start.md#writable-and-executable-memory), beside `executable_mapping_block`.
- `other_process_limits_block` lets the process call `prlimit64` on another process.
- `other_process_scheduling_block` lets the process change the priority and scheduling of processes outside its cgroup.

A step that writes kernel settings, and a service that sets the clock through a device, state what they need:

```toml
[[steps]]
run_command = ["/usr/sbin/set-sysctls"]
write_paths = ["/proc/sys"]
disabled_defaults = ["protected_paths"]

[[services]]
name = "clock"
command = ["/usr/bin/clock"]
memory_max = "32M"
allowed_system_calls = "any"
capabilities = ["CAP_SYS_TIME"]
devices = ["/dev/ptp0"]
```

A service with an `image_root` refuses `protected_paths` and `private_devices`, because [its root](run.md#an-images-root) holds its own. A helper refuses `disabled_defaults`.

## What the defaults leave shared

A service with `outside_domains` shares the machine's filesystem, `/tmp` included, unless an `image_root` gives it one of its own. A service shares the machine's network unless a `private_network_namespace` gives it one of its own or a `network_namespace` names another. A service of user 0 also connects to the Unix sockets that user 0 reaches. For the limits of memory and disk that a service states, see [the command and its runs](service-settings.md#the-command-and-its-runs) and [the disk limit](service-settings.md#the-disk-limit).
