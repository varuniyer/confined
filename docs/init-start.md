# How the init starts

The init sets its umask to 022 before anything else, so each step, helper, and service creates its files with no write bit for the group or for other users. A service that needs a stricter umask sets its own.

PID 1 then refuses itself memory that is writable and executable, with `PR_SET_MDWE`, `PR_MDWE_REFUSE_EXEC_GAIN`, and `PR_MDWE_NO_INHERIT`. The last flag limits the call to PID 1, and [each process that PID 1 starts](#writable-and-executable-memory) makes its own. PID 1 sets it ahead of every system call filter, so each `allowed_system_calls` list holds only the calls of its own program. `PR_MDWE_NO_INHERIT` takes Linux 6.6, and the init restarts a machine whose kernel refuses the call. The process of [the run mode](run.md) makes the same call for itself and goes on when it fails.

PID 1 then sets two resource limits, which each step, helper, and service and the subreaper inherit, and it restarts the machine when a call fails. The limit of open file descriptors is 1024 with a hard limit of 524288, so a program that calls `select` finds the customary limit, and a program that needs more descriptors raises its own limit. The limit of a core file's size is 0 with a hard limit of 0, so the kernel writes a core file for none of them under the core pattern that the init sets (see [The kernel settings](#the-kernel-settings)).

PID 1 refuses a configuration that holds an unknown key, a key in another case, a repeated key, a `null`, or text after its value, because each could leave a service without a confinement that the file appears to state.

PID 1 reads `/etc/confined.json` whatever its arguments and its environment hold, because the kernel passes the words of its command line that it leaves unrecognized to the init. An initrd of systemd passed the init its path alone as its arguments and passed those `name=value` words in its environment (Fedora 45 on EC2, kernel 7.3.9). A test places its configuration at that path, with a bind mount or in a mount namespace of its own. A process other than PID 1 runs the init's binary as the launch image of a service, a helper, or a step, or with the arguments of [the run mode](run.md), and it ends with an error under other arguments.

The kernel also gives PID 1 an environment, which holds each `name=value` word of its command line that it leaves unrecognized. The image that the kernel or a switch-root starts executes itself once, as its first act, under the name `execute_again` with the argument 0 and with an environment of `PATH=/usr/sbin:/usr/bin` alone. Every later image of the init starts with that environment, the image after an `execute_again` step and the subreaper included. A step and a helper start with it too, and a service starts with it and its `environment` entries.

Go's runtime reads `GODEBUG`, `GOTRACEBACK`, `GOGC`, `GOMEMLIMIT`, and `GOMAXPROCS` before the init's code runs. In the first image those five can turn on the runtime's trace output and change its garbage collection and its thread count, until that image executes itself. A binary built with `CGO_ENABLED=0` is static, so the kernel alone loads it, whatever a variable such as `LD_PRELOAD` holds.

An `execute_again` step executes the init again under the name `execute_again`, with the number of the next step as its one argument. The kernel and an initrd's switch-root name the init by its path, so only the init gives that name, and only an image under another name executes itself at its start.

Go's runtime adds `GOTRACEBACK=none` to the environment of an image that a secure exec started, and an exec into another SELinux domain is a secure one. An image under the name `execute_again` therefore sets its environment to `PATH=/usr/sbin:/usr/bin` again before it performs a step, so PID 1 passes the runtime's variable to no step, helper, service, or later image. In such an image the runtime ends a crashed init without a stack trace. The launch image passes on the environment that PID 1 gave it, so a service or a helper receives `GOTRACEBACK=none` beside its entries where the exec of the launch image itself is a secure one.

The init logs every line that a step wrote before it performs the next step, so the output of a step before an `execute_again` or a `switch_root` step reaches the console. Where a process that the step left running holds the output open, the init goes on one second after the step ended and logs that process's later lines until its next image. The subreaper waits the same second for the output of the service or helper whose end ends it.

In a rootless Podman container, a shell with umask 0 executed the init as PID 1 with the arguments `/etc/other.json` and `no_timer_check`. The init performed the steps of `/etc/confined.json`, and the step after an `execute_again` step read `execute_again 3` as PID 1's command line. PID 1, each service, and each helper read `Umask` 0022. A service as user 1001 made a file with mode 644 and a directory with mode 755. `/run/confined` kept mode 711, and the limiter's socket kept mode 600 (kernel 7.3.9, 2026-12-19).

In such a container, the init started with `GODEBUG`, `CONFINED_STEP`, `LD_PRELOAD`, and `PATH=/hostile` in its environment. A step, the image after an `execute_again` step, each helper, and the subreaper each read `PATH=/usr/sbin:/usr/bin` alone in their `environ` file, and a service read it with its own entry. The init logged all 20000 lines of a step before the `execute_again` step that followed it (kernel 7.3.9, 2026-12-19).

In such a container, the init's file carried the set-group-ID bit of another group, so each exec of it was a secure one. The init performed its steps across an `execute_again` step, started its services, and dropped its privileges. A step, the image after the `execute_again` step, and the subreaper each read `PATH=/usr/sbin:/usr/bin` alone, and a service and each helper read `GOTRACEBACK=none` beside it (kernel 7.3.9, 2026-12-19).

## Writable and executable memory

The launch image of each step, helper, and service and of the [subreaper](privilege-drop.md) sets `PR_MDWE_REFUSE_EXEC_GAIN` on itself ahead of its command, and every process that the command starts keeps it. The kernel then answers a mapping that is writable and executable, and execute permission on a mapping that lacks it, with "Permission denied". The start fails where the kernel refuses the call.

A step or service that writes its own code, such as a JIT compiler, names `writable_executable_memory_block` and `executable_mapping_block` in [`disabled_defaults`](defaults.md#going-without-a-default). The init refuses a configuration that names the former without the latter. An inherited flag stays set on every process beneath the one that holds it. Where an outer parent set it, such as the initrd's confined ahead of a `switch_root` step, the start of a step or service that names `writable_executable_memory_block` fails.

## The kernel settings

PID 1 writes a fixed list of kernel settings under `/proc/sys` before the first `run_command` step that an image of the init performs, or after the image's last step where every step is of another kind. A configuration therefore mounts `/proc` in a step ahead of its first `run_command` step. The init restarts the machine when a write fails, with two exceptions that it logs. It passes over a setting that is absent and that depends on an option of the kernel's build. A kernel without `CONFIG_MODULES` lacks `kernel.modules_disabled` and `kernel.modprobe`, and it answers `init_module` with "Function not implemented". Where one of the two is absent and `init_module` without a module gets another answer, the init restarts the machine, because a step with `CAP_SYS_ADMIN` can cover `/proc/sys` and so hide the two files of a kernel that loads modules. Inside a user namespace, as in a rootless container, it passes over each setting that the kernel keeps from that namespace, because the machine around the container sets it.

- `user.max_user_namespaces=0` makes the kernel refuse each new user namespace.
- `kernel.io_uring_disabled=2` makes the kernel refuse each new io_uring.
- `kernel.unprivileged_bpf_disabled=1` and `net.core.bpf_jit_harden=2` keep `bpf` to processes with `CAP_BPF` or `CAP_SYS_ADMIN` and harden the code of every BPF program. The kernel keeps the 1 until the machine restarts, where a later write can lower a 2.
- `kernel.yama.ptrace_scope=2` keeps tracing to processes with `CAP_SYS_PTRACE`.
- `kernel.perf_event_paranoid=3` and `vm.unprivileged_userfaultfd=0` keep kernel profiling and the handling of kernel page faults to privileged processes. A kernel without the distributions' patch reads 3 as 2.
- `kernel.kptr_restrict=2` and `kernel.dmesg_restrict=1` hide kernel addresses from every process and the kernel log from processes without `CAP_SYSLOG`.
- `kernel.kexec_load_disabled=1` makes the kernel refuse to load another kernel.
- `kernel.sysrq=0` turns the SysRq key off.
- `dev.tty.ldisc_autoload=0` and `dev.tty.legacy_tiocsti=0` keep a process from loading a line discipline module and from putting input into a terminal.
- `fs.protected_symlinks=1`, `fs.protected_hardlinks=1`, `fs.protected_fifos=2`, and `fs.protected_regular=2` keep a process from following a link, linking a file, or opening a FIFO or a file that another user placed in a sticky directory that others write.
- `fs.suid_dumpable=0` keeps a process that changed its user and group numbers from a core dump.
- `kernel.core_pattern=core` names a file, for which the kernel honors the core limit of 0. Under a pattern that starts with `|`, as the initrd of systemd leaves, the kernel starts the pattern's command as user 0 and hands it the memory of each process that a signal ends with a core dump, whatever that process's limit is.
- `vm.mmap_rnd_bits` takes the highest number up to 33 that the kernel accepts, the most random bits of a mapping's address.
- `vm.memfd_noexec=2` makes `memfd_create` refuse an executable memory file and keeps every other memory file from execution. A program that executes a memory file, such as a container runtime that copies itself into one, fails under it. A process still maps a memory file executable where [its defaults](defaults.md#executable-mappings) leave executable mappings open.
- `net.ipv4.ip_forward=0` keeps the machine from forwarding packets between interfaces.
- `net.mptcp.enabled=0` turns MPTCP off in the network that the init starts in (see [The confinement](service-settings.md#the-confinement)).
- `net.ipv4.tcp_rfc1337=1` makes a closed connection in its wait state ignore a reset.
- `accept_redirects=0`, `send_redirects=0`, and `accept_source_route=0` under `net.ipv4.conf.all` and `net.ipv4.conf.default`, and the first and the third under `net.ipv6.conf.all` and `net.ipv6.conf.default`, make the machine ignore ICMP redirects and source-routed packets and stop sending redirects.

After its last step and before its first service, PID 1 writes `kernel.core_pattern=core` a second time, because a step's command can change it. It empties `kernel.modprobe`, the path of the program that the kernel starts as user 0 when it lacks a module, so the kernel starts none. It then writes `kernel.modules_disabled=1`, after which the kernel refuses every module until the machine restarts. A `run_command` step therefore loads each module that a service needs later, by name, such as with `modprobe`, because the kernel then also refuses the modules that it would load on a first use: a filesystem type, a network protocol, or an expression of an nftables ruleset.
