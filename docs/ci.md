# CI on CodeCommit

`ci/template.yaml` is a CloudFormation stack that runs on each push to `main` of the CodeCommit repository `confined`. A push starts a Step Functions execution, which checks the commit on a throwaway m9g.xlarge instance and then builds the next CI image on a second one. Both boot the image that the last passing run made.

`ci` in [`ci/`](../ci) checks a commit of the CodeCommit repository `confined` on a throwaway instance whose PID 1 is confined. `ci run` reads the instance's tags and the role's credentials from the instance metadata service, and it calls CodeCommit and S3 through the `aws` package of signed-go-build, which signs each request with Signature Version 4 over Go's standard library. `ci/go.mod` replaces signed-go-build with the directory `../../signed-go-build`, so `ci` compiles with that repository's checkout beside this one. It takes the run from these tags:

- `Phase` is `check`, `build`, `status`, at which `ci` records [a failed run at GitHub](#the-status-at-github), or, for [the boot test](#the-build-phase) of a new image, `boot`, at which `ci` only powers its instance off.
- `Commit` is the commit's ID of 40 hex digits.
- `Run` names the run, and `Bucket` names the log bucket.
- `GitHubRepository` names the GitHub repository as OWNER/REPO, and `GitHubTokenParameter` names the Parameter Store parameter of the GitHub token.

The run formats the blank volume of 40 GiB and mounts it at `/var`. The image's Go command downloads go.dev's newest release as a module, which it verifies against Go's checksum database. The run then writes the commit's files from CodeCommit's API. Beside them it writes the files of `main` in the CodeCommit repositories `signed-go-build` and `TOML-to-JSON`, whose packages `ci` imports, and `Go-CI-checks`, which the check command imports. It runs `go vet` and `go test` in `ci/`, and then `go run ./check` on the commit. It records `runs/<run>/check/booted` at its start, its output at `runs/<run>/check/log`, and `runs/<run>/check/passed` on success. It powers the instance off after 100 minutes at the latest.

## The kernel

`buildKernel` of [`ci/kernel.go`](../ci/kernel.go) compiles the image's kernel from kernel.org's signed source.

## The image's disk

`makeImage` of [`ci/build.go`](../ci/build.go) writes the image to a blank volume of 8 GiB that the instance holds as `/dev/sdg`, and it registers the volume's snapshot as an AMI. The disk has an EFI system partition, which holds the kernel as `EFI/BOOT/BOOTAA64.EFI`, and a root partition. The root filesystem is the [builder of sealed-Go-Linux](#signed-and-unsigned-inputs) with confined's commands and `ci`. `makeImage` compiles them from a checkout with `GOPROXY=off`, and `ci` with the checkouts of signed-go-build and TOML-to-JSON beside it. It converts `ci/confined.toml` to JSON as `/etc/confined.json`.

## The build phase

The build phase takes a run whose `Phase` tag is `build`, and it powers off as the check phase does. It writes `main` of the CodeCommit repositories `signed-go-build` and `TOML-to-JSON` beside the commit, makes [an image](#the-images-disk) from the three, and starts an instance of it, which records a pass once `ci` runs under its confined. It records the new AMI in `/confined-ci/image` and the previous one in `/confined-ci/previous-image`, and it removes every older CI image. The instance's `BootTemplate` tag names the launch template of the boot test.

When the current image's instance records no start, the execution runs the check on the previous image and builds from that one. Each instance powers off after 100 minutes, and the execution terminates it after 110.

## The status at GitHub

Each run records its result as the status `CI` of its commit at GitHub, which shows it beside the commit. `ci` calls the `githubrelease` package of signed-go-build for it, under the token of the stack's `GitHubTokenParameter`. The build role alone reads the token.

- The build phase records `success` once it has promoted the new image. A refusal by GitHub is logged, and the phase still passes.
- The execution starts one more instance after a check that started and recorded no pass, and after a build that recorded none. That instance runs under the build role, on the image that the failed phase ran on, with the `Phase` tag `status`. It records `failure` with the run's name. The log bucket holds the phases' logs under that name. The execution then fails.

GitHub refuses a status for a commit that it lacks, so push `main` to GitHub before or with the push to CodeCommit.

## What the check can reach

The check runs the commit's tests and the modules that `go get -u` and `govulncheck@latest` fetch as `nobody`, and then the init's tests as root with every capability. The tests of `ci` run as root too. Its code can take every credential of its instance. That instance's role reads this repository, `signed-go-build`, `TOML-to-JSON`, and `Go-CI-checks`, and writes `runs/*/check/*` in the log bucket. The builder key's policy, which sealed-Go-Linux sets, denies `kms:Sign` to the check role, and sealed-Go-Linux grants writes to the `sealed-go-linux-builder-<ACCOUNT_ID>` bucket to its publisher. The build reads nothing that the check wrote. The boundary is therefore EC2's isolation of two instances and IAM.

The boundary leaves these:

- The check states its own verdict, so code that runs in it can record a pass. The build then makes the image from the commit, which holds no code of those modules.
- The check role can write the check records of another execution that runs at the same time.
- A push to `main` controls the next image's PID 1 and `ci`, which run with the build role in the run after it. A push to `main` of signed-go-build or TOML-to-JSON controls the packages that `ci` imports in the image of the next run. Each phase reads both branches at its own start, so the build can compile a later commit of either than the check tested.

## Signed and unsigned inputs

- [The kernel](#the-kernel) comes from a signed tar. confined and `ci` are compiled from the commit, and the packages that `ci` imports from `main` of signed-go-build and TOML-to-JSON. CodeCommit and IAM protect all three.
- The rest of the tree is the builder that [sealed-Go-Linux](https://github.com/varuniyer/sealed-Go-Linux) builds from upstream's signed sources. Its publisher writes the builder as an EROFS image to the `sealed-go-linux-builder-<ACCOUNT_ID>` bucket with signed-go-build. Each build reads the latest statement there through the `signedbuild` package of signed-go-build, and its signature must verify under the KMS key `alias/sealed-go-linux-builder`. The image must have the SHA-256 that the statement holds, and the builder's `fsck.erofs` in the CI image unpacks it.
- The check updates the modules with `go get -u` and runs `govulncheck@latest`, which Go verifies against its checksum database.
- The AMI holds an empty set of UEFI Secure Boot keys, so the firmware starts the kernel unverified.

## The first image

Deploy sealed-Go-Linux and publish its first builder before the first image, which holds that builder. Make the first image on a throwaway arm64 instance of a Fedora cloud AMI that has git, at least 8 vCPUs, the instance profile `confined-ci-build`, an empty 8 GiB volume at `/dev/sdg`, and a root volume of 60 GiB.

As root, from a checkout of sealed-Go-Linux, with checkouts of this repository at `/root/confined`, of signed-go-build at `/root/signed-go-build`, and of TOML-to-JSON at `/root/TOML-to-JSON`, get Go and assemble the builder's tree with sealed-Go-Linux's `build-stage`, which compiles the builder's tools:
```
bash instance/fetch-go.sh
/go/bin/go -C /root/confined/init build -o /usr/local/bin/confined-init .
/go/bin/go -C build-stage build -o /usr/local/bin/build-stage .
systemd-run --scope -p Delegate=yes -p 'IPAddressDeny=169.254.169.254 fd00:ec2::254' build-stage -work /var/lib/build -output /:/var/lib/builder source-builder
```
Then run the bootstrap in that tree, where it finds the tools:
```
cd /var/lib/builder
mkdir -p proc sys dev checkout signed-go-build TOML-to-JSON mnt/go etc
touch etc/resolv.conf
mount -t proc proc proc
mount --rbind /sys sys
mount --rbind /dev dev
mount --bind /root/confined checkout
mount --bind /root/signed-go-build signed-go-build
mount --bind /root/TOML-to-JSON TOML-to-JSON
mount --bind /go mnt/go
mount --bind /etc/resolv.conf etc/resolv.conf
chroot . /usr/bin/env -i HOME=/var PATH=/mnt/go/bin:/usr/local/bin:/usr/sbin:/usr/bin CGO_ENABLED=0 GOTOOLCHAIN=local go -C /checkout/ci run . bootstrap /checkout
```
Terminate the instance afterward.

## Deploying

1. To show each run's status at GitHub, store a fine-grained GitHub token whose only access is this repository, with the repository permission Commit statuses and write access. Run signed-go-build's `set-github-tokens` command in a checkout beside this one. It asks about each repository of its `ci/stacks.toml`. Answer `y` for `confined`, and type the token, which the terminal leaves unechoed:
   ```
   go -C ../signed-go-build/ci run . set-github-tokens
   ```
   The stack reads `/signed-go-build/confined/github-token`, where that command stores it, unless `GitHubTokenParameter` names another parameter. A [signed-go-build CI stack](https://github.com/varuniyer/signed-go-build/blob/main/docs/ci.md) for this repository reads the same parameter, and its token also takes the permission Contents.
2. Create the stack with the default VPC's ID and the GitHub repository:
   ```
   aws cloudformation deploy --stack-name confined-ci --template-file ci/template.yaml --capabilities CAPABILITY_NAMED_IAM --parameter-overrides VpcId=<vpc> GitHubRepository=<owner>/<repo>
   ```
3. Make [the first image](#the-first-image).
4. Run a commit that is on `main` by starting the state machine with the input `{"detail": {"commitId": "<commit>"}}`.


`runs/<execution name>/<phase>/log` in the log bucket holds a phase's output for 30 days, and the instance's console holds it while the instance exists.
