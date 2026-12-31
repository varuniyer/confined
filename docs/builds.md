# Builds

The image build of [sealed-Go-Linux](https://github.com/varuniyer/sealed-Go-Linux) runs `go run ./check` from this repository's root, as root on a throwaway Fedora instance or an image of [CI on CodeCommit](ci.md) with the newest stable Go, and publishes the image only when it passes. The command runs the unit tests and the other checks. It fuzzes `FuzzAnswerLease` for 60 seconds. It runs the tests of the init, of its packet filter, and of its DHCP client again as root. The DHCP client's tests run in a new network namespace. The command also builds for arm64 and amd64. It fails when the committed system call lists differ from the generator's output.

Each `go.mod`'s `go` line, the one Go version that the file holds, is the oldest release whose go command builds the module. [`check/`](../check/main.go) holds the commands of each check and of the module update that precedes them. The check command imports my Go-CI-checks package under the name `gocichecks`, which go.mod replaces with the directory `../Go-CI-checks`, so a run of the check needs that repository's checkout beside this one. The check also compiles [`generate-configuration`](generator.md#a-configuration-with-generated-settings), with the checkout that the generator's page names. The check command leaves out the `ci` module, which needs a checkout of signed-go-build too (see [CI on CodeCommit](ci.md) for its checks).

## The system call lists of the init's commands

`generator/init-system-calls/` holds what the generator prints for the init, the subreaper, the connection limiter, and the outbound proxy on each architecture: a `.list` file and a `.json` file (see [The system call filter of a Go program](generator.md#the-system-call-filter-of-a-go-program)). The init's files lie in the directory itself and each other command's in a directory of its name. A module update, a new Go release, or a change to one of the four commands can change the generator's output. After any of them, this command writes the files again under the newest stable Go release, and `git diff` shows what changed:

```
go run ./check write-system-call-lists
```
