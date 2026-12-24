# CI on CodeCommit

`ci` in [`ci/`](../ci) checks a commit of the CodeCommit repository `confined` on a throwaway instance whose PID 1 is confined. `ci run` reads the instance's tags and the role's credentials from the instance metadata service, and it calls CodeCommit and S3 with Signature Version 4 over Go's standard library. It takes the run from these tags:

- `Phase` is `check`.
- `Commit` is the commit's ID of 40 hex digits.
- `Run` names the run, and `Bucket` names the log bucket.

The run formats the blank volume of 40 GiB and mounts it at `/var`. The image's Go command downloads go.dev's newest release as a module, which it verifies against Go's checksum database. The run then writes the commit's files from CodeCommit's API and runs `go run ./check` on them. It records `runs/<run>/check/booted` at its start, its output at `runs/<run>/check/log`, and `runs/<run>/check/passed` on success. It powers the instance off after 100 minutes at the latest.

## The kernel

`buildKernel` of [`ci/kernel.go`](../ci/kernel.go) compiles the image's kernel from kernel.org's signed source.
