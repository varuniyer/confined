# The defaults

Every service and `run_command` step gets these defaults without a setting. Where a default stands in a program's way, the service or step names what it needs. The [subreaper](privilege-drop.md) gets the system call filter.

## Capabilities and groups

[A service's user and group](service-user-and-group.md) states the capabilities and supplementary groups of each process. User 0 without a capability still owns the files of user 0, so it reads and writes them. It needs `CAP_DAC_READ_SEARCH` to read another user's private files, `CAP_DAC_OVERRIDE` to write them, `CAP_FOWNER` to change their mode or label, and `CAP_CHOWN` to give a file away.

## The system call filter

A process without an `allowed_system_calls` list runs under a default filter, which follows Podman's default profile. A call that it refuses fails with "Operation not permitted":

- [`init/default-filter.go`](../init/default-filter.go) lists the calls that it refuses, each with the capability that permits it, if any does.
- It refuses `personality` with a value other than 0, `PER_LINUX32`, `UNAME26`, the two combined, and the query 0xffffffff.
- It refuses `socket` of the family `AF_ALG` or `AF_VSOCK`, unless an `allowed_sockets` list names the sockets.

It answers "Function not implemented" for a call whose number is past 471, `rseq_slice_yield`.

## Protected paths

In a process's mount namespace, the paths of the machine's kernel settings and `/sys`, with the filesystems below it, are read-only. The files that show the machine's memory, keys, firmware, and hardware are masked, a file by `/dev/null` and a directory by an empty one. [`init/protected-paths.go`](../init/protected-paths.go) lists both.

Under an SELinux policy, the domain of the init needs `mounton` on the types of these paths, and a container that runs the init needs to allow these mounts. A start fails where the kernel refuses one.

The [subreaper](privilege-drop.md), and a process whose list names `CAP_SYS_ADMIN`, keep the mount namespace of the init, the latter because it could unmount the protection and mounts filesystems for the machine. A step that mounts a filesystem lists the capability, because a mount of a step without it ends with the step.
