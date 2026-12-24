# CI on CodeCommit

`ci/template.yaml` is a CloudFormation stack that runs on each push to `main` of the CodeCommit repository `confined`. A push starts a Step Functions execution, which checks the commit on a throwaway m9g.xlarge instance and then builds the next CI image on a second one. Both boot the image that the last passing run made.

`ci` in [`ci/`](../ci) checks a commit of the CodeCommit repository `confined` on a throwaway instance whose PID 1 is confined. `ci run` reads the instance's tags and the role's credentials from the instance metadata service, and it calls CodeCommit and S3 with Signature Version 4 over Go's standard library. It takes the run from these tags:

- `Phase` is `check`, `build`, or, for [the boot test](#the-build-phase) of a new image, `boot`, at which `ci` only powers its instance off.
- `Commit` is the commit's ID of 40 hex digits.
- `Run` names the run, and `Bucket` names the log bucket.

The run formats the blank volume of 40 GiB and mounts it at `/var`. The image's Go command downloads go.dev's newest release as a module, which it verifies against Go's checksum database. The run then writes the commit's files from CodeCommit's API and runs `go run ./check` on them. It records `runs/<run>/check/booted` at its start, its output at `runs/<run>/check/log`, and `runs/<run>/check/passed` on success. It powers the instance off after 100 minutes at the latest.

## The kernel

`buildKernel` of [`ci/kernel.go`](../ci/kernel.go) compiles the image's kernel from kernel.org's signed source.

## The image's disk

`makeImage` of [`ci/build.go`](../ci/build.go) writes the image to a blank volume of 8 GiB that the instance holds as `/dev/sdg`, and it registers the volume's snapshot as an AMI. The disk has an EFI system partition, which holds the kernel as `EFI/BOOT/BOOTAA64.EFI`, and a root partition. The root filesystem is the running root with confined's commands and `ci`. `makeImage` compiles them from a checkout with `GOPROXY=off`. It installs `ci/confined.json` as `/etc/confined.json`.

## The build phase

The build phase takes a run whose `Phase` tag is `build`, and it powers off as the check phase does. It makes [an image](#the-images-disk) from the commit and starts an instance of it, which records a pass once `ci` runs under its confined. It then publishes the image's tree, without its Go and resolver link, as `builder.tar` in the release bucket and replaces the bucket's `latest`. The build of [bootc-sealed-VM](https://github.com/varuniyer/bootc-sealed-VM) starts its stages from that archive. It records the new AMI in `/confined-ci/image` and the previous one in `/confined-ci/previous-image`, and it removes every older CI image. The instance's `BootTemplate`, `KeyId`, and `ReleaseBucket` tags name the launch template of the boot test, the KMS key, and the release bucket.

`latest` holds the base64 ECDSA signature of the KMS key, a newline, and the signed manifest: `release`, `commit`, the archive's S3 `version`, and `builder` with the archive's `size` and the SHA-256 of each 4 MiB in `chunk_sha256`.

When the current image's instance records no start, the execution runs the check on the previous image and builds from that one. Each instance powers off after 100 minutes, and the execution terminates it after 110.

## What the check can reach

The check runs the commit's tests and the modules that `go get -u` and `govulncheck@latest` fetch, as root with every capability. It can take every credential of its instance. That instance's role reads this repository and writes `runs/*/check/*` in the log bucket. The signing key's policy denies `kms:Sign` to every principal but the build role, and the build runs on another instance after the check's has ended. The build reads nothing that the check wrote. The boundary is therefore EC2's isolation of two instances and IAM.

The boundary leaves these:

- The check states its own verdict, so code that runs in it can record a pass. The build then signs the commit's build, which holds no code of those modules.
- The check role can write the check records of another execution that runs at the same time.
- A push to `main` controls the next image's PID 1 and `ci`, which run with the build role in the run after it. Push access to the repository is access to the signing key.

## Signed and unsigned inputs

- [The kernel](#the-kernel) comes from a signed tar. confined and `ci` are compiled from the commit, which CodeCommit and IAM protect.
- The rest of the tree is the root that `build-toolchain` of bootc-sealed-VM builds from upstream's signed sources. Each image copies it from the one before it, so it stays at the versions of the bootstrap. A new bootstrap updates it.
- The check updates the modules with `go get -u` and runs `govulncheck@latest`, which Go verifies against its checksum database.
- The AMI holds an empty set of UEFI Secure Boot keys, so the firmware starts the kernel unverified.

## The first image

Make the first image on an arm64 instance that has podman, at least 8 vCPUs, the instance profile `confined-ci-build`, an instance metadata hop limit of 2, an empty 8 GiB volume at `/dev/sdg`, and a root volume of 60 GiB. From a checkout of bootc-sealed-VM, with a checkout of this repository at `/root/confined`:
```
sudo podman build -t localhost/go-release --target go-release .
sudo podman build -t localhost/source-builder --target source-builder .
sudo podman volume rm --force confined-ci-var
sudo podman run --rm --privileged --network=host -v /dev:/dev -v confined-ci-var:/var -v /root/confined:/checkout \
  --mount type=image,source=localhost/go-release,destination=/mnt/go-release -w /checkout \
  -e HOME=/var -e PATH=/mnt/go-release/go/bin:/usr/local/bin:/usr/sbin:/usr/bin -e CGO_ENABLED=0 -e GOTOOLCHAIN=local \
  localhost/source-builder go run ./ci bootstrap /checkout
```

## Deploying

1. Create the stack with the default VPC's ID:
   ```
   aws cloudformation deploy --stack-name confined-ci --template-file ci/template.yaml --capabilities CAPABILITY_NAMED_IAM --parameter-overrides VpcId=<vpc>
   ```
2. Make [the first image](#the-first-image).
3. Run a commit that is on `main` by starting the state machine with the input `{"detail": {"commitId": "<commit>"}}`.


`runs/<execution name>/<phase>/log` in the log bucket holds a phase's output for 30 days, and the instance's console holds it while the instance exists.
