# Kernel CVEs

`match-kernel-cves` lists, for each service of a `confined.json`, the CVEs that affect a kernel release and lie in code that the service's settings let it reach, with the setting whose change removes the reach. It reads a clone of the kernel CNA's [vulns repository](https://git.kernel.org/pub/scm/linux/security/vulns.git) and only local files, so the configuration stays on the machine:

```
git clone --depth 1 https://git.kernel.org/pub/scm/linux/security/vulns.git
(cd generator && CGO_ENABLED=0 go build -o ../build/ ./match-kernel-cves)
build/match-kernel-cves -kernel-config .config arm64 7.3.11 vulns generated.json
```

A star in the output marks a CVE whose record lacks a mainline release with its fix, so a release newer than its stable fixes still counts as affected.

The arguments are the architecture, `arm64` or `amd64`, the kernel release, the clone, and the configuration. The result is as current as the clone. Pass the configuration that [`generate-configuration`](generator.md#a-configuration-with-generated-settings) printed: a `generate` table in place of `allowed_system_calls` makes the command assume every call that the default filter passes, and say so.

## How a record is matched

- A record affects the release when the release numbers of one of its entries say so. A record without release numbers affects every release.
- A record names the source files that its fix changed. [`source-paths.go`](../generator/match-kernel-cves/source-paths.go) maps the start of a path to what a service needs to enter the code: system calls, sockets, capabilities, a mounted file system, a device, or ioctl requests. A row can also say that every process runs the code, or that a sysctl of the init keeps every service from it.
- A service's settings are read as the init reads [its confinement](service-settings.md#the-confinement), apart from what the default filter and the init's kernel settings still refuse. The file systems come from the `mount` and `partition` steps, plus `/proc` and `/sys`.
- `-kernel-config` takes the kernel's whole `.config` and drops the files whose row names a symbol that it leaves off. The command refuses a fragment. Without it, only the code of other architectures is dropped as not built.

## What a match means

A match says that the service can enter code of a file that the record names. Whether the bug lies on a path that the service's calls take, whether the service can set up the state that triggers it, and whether someone can exploit it each take reading the record. The other results have this scope:

- Most records lie in files that the table leaves unclassified, such as most drivers. The command counts them by area and leaves each one unjudged.
- Many rows of the table match a whole directory, so a match holds for each file below it, whichever system call reaches the faulty line.
- "Reached by no service" and "kept from every service" describe the services alone. A step, the init, a driver that handles an interrupt, a packet from outside, or a process outside the init can still run the code.
- The command matches the code of every module. Drop by hand the CVEs of a module that stays unloaded when the init writes `kernel.modules_disabled`, which puts that code out of reach.
- The sysctls that keep code from services hold where the init writes them. In [the run mode](run.md) or a user namespace, the machine's settings hold.
- Release numbers are those of kernel.org. Check the list of a distribution's kernel against its changelog, which names the fixes that it adds.
