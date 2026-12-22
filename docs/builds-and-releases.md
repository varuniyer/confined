# Builds and releases

`.github/workflows/ci.yml` tests `main` on each push and on each run that a request to GitHub's API starts (see [The daily run](#the-daily-run)), and it releases each tag. Every run takes the newest stable Go release, whose name it reads from go.dev and sets as `GOTOOLCHAIN`, so a run fails when the code or the system call lists fail under a new release. Each `go.mod`'s `go` line, the one Go version that the file holds, is the oldest release whose go command builds the module. Under that Go, every run first takes the newest version of every module that `init/` and `generator/` require. Go's checksum database checks each download. The same update runs locally in each of the two directories:

```
go get -u -t ./... && go mod tidy
```

Each run also runs `govulncheck` on both modules and fails when their code reaches a known vulnerability. Each run lists the packages that the commands of `init/` compile in on each architecture and fails when one comes from another module.

A release holds every command for arm64 and amd64. It also holds `generator-go.mod` and `generator-go.sum`, the module versions that the release was built from, and the run writes the Go release that built it into `generator-go.mod`'s `toolchain` line. A build with those two files in place of `generator/go.mod` and `generator/go.sum` takes the same versions.

## The system call lists of the init's commands

`generator/init-system-calls/` holds what the generator prints for the init, the subreaper, the connection limiter, and the outbound proxy on each architecture: a `.list` file and a `.json` file (see [The system call filter of a Go program](generator.md#the-system-call-filter-of-a-go-program)). The init's files lie in the directory itself and each other command's in a directory of its name. Each run writes the files again after the module update and fails with their diff when one changed. A module update or a new Go release that changes the generator's output therefore shows in the run, whose error names the Go release that it ran. After such a failure or a change to one of the four commands, these commands write the files again under the newest stable Go release:

```
export CGO_ENABLED=0
(cd generator && go build -o ../build/ ./go-system-calls ./allowed-system-calls)
for command in . subreaper connection-limiter outbound-proxy; do
  for architecture in arm64 amd64; do
    (cd init && GOARCH=$architecture ../build/go-system-calls ./$command > ../generator/init-system-calls/$command/$architecture.list)
    build/allowed-system-calls $architecture generator/init-system-calls/$command/$architecture.list > generator/init-system-calls/$command/$architecture.json
  done
done
```

## The daily run

`aws/daily-workflow-runs.yaml` is a CloudFormation template. Its stack makes one EventBridge rule for each repository in its `Repositories` parameter, and each rule asks GitHub once a day, at 05:40 UTC, to start `ci.yml` on `main` of that repository. To deploy it:

1. Create a fine-grained GitHub token that reaches only the listed repositories and holds the Actions permission with read and write access.
2. Store the token in a Secrets Manager secret. This command reads the token from the terminal, so paste it and press Ctrl-D:

   ```
   aws secretsmanager create-secret \
     --name github-workflow-token \
     --secret-string file:///dev/stdin
   ```

3. Create the stack with the secret's name:

   ```
   aws cloudformation deploy --stack-name daily-workflow-runs --template-file aws/daily-workflow-runs.yaml \
     --parameter-overrides TokenSecretName=github-workflow-token --capabilities CAPABILITY_IAM CAPABILITY_AUTO_EXPAND
   ```

The token expires on the date GitHub gave it, and the daily runs stop then. CloudFormation reads the secret only when it creates or updates the connection, so store the next token in a secret of another name and run the deploy command with that name.
