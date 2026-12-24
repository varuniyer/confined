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
