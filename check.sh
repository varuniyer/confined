#!/usr/bin/env bash
# Runs every check of this repository, as root on a throwaway Fedora instance with the newest stable Go on PATH.
# The checks run as nobody on a copy of the checkout, and then the init's tests run again as root.
set -euo pipefail
# The lock makes the checks of the other repositories on this instance wait, because one dnf runs at a time.
flock /var/tmp/check-dnf.lock dnf -y -q install git diffutils findutils util-linux
work=$(mktemp -d /var/tmp/c.XXXXXX)
trap 'rm -rf "$work"' EXIT
cp -a "$(dirname "$(realpath "$0")")" "$work/repository"
mkdir "$work/home" "$work/tmp"
chown -R nobody:nobody "$work"
chmod 755 "$work"
# /tmp is memory on Fedora, so builds and tests write under $work.
export work CGO_ENABLED=0 GOFLAGS='-trimpath -buildvcs=false' architectures='arm64 amd64'

# in_parallel runs each command in the background, prints each log whole, and fails if any command failed. A
# background job starts with SIGINT and SIGQUIT ignored, which the tests of signals must not inherit.
in_parallel() {
    local command pid status=0 index=0 pids=() logs=()
    for command in "$@"; do
        logs+=("$(mktemp "$work/tmp/log.XXXXXX")")
        (trap - INT QUIT; $command) > "${logs[-1]}" 2>&1 &
        pids+=($!)
    done
    for command in "$@"; do
        pid=${pids[index]}
        if wait "$pid"; then echo "=== The check $command passed."; else echo "=== The check $command failed."; status=1; fi
        cat "${logs[index]}"
        index=$((index + 1))
    done
    return "$status"
}

module_checks() {
    cd "$1"
    unformatted=$("$(go env GOROOT)/bin/gofmt" -l .)
    [ -z "$unformatted" ] || { echo "gofmt would change these files: $unformatted"; exit 1; }
    go vet ./...
    go test ./...
    go run golang.org/x/vuln/cmd/govulncheck@latest ./...
    for architecture in $architectures; do
        GOARCH=$architecture go build -o "$work/build-$architecture/" ./...
    done
}

standard_library_check() {
    # Every package that a command of the init module compiles in belongs to the standard library or the module.
    for architecture in $architectures; do
        outside=$(cd init && GOARCH=$architecture go list -deps -f '{{if not (or .Standard .Module.Main)}}{{.ImportPath}}{{end}}' ./...)
        [ -z "$outside" ] || { echo "These packages come from outside the standard library: $outside"; exit 1; }
    done
}

stale_lists() {
    echo "The system call lists are stale. Write them again with the commands in docs/builds.md."
    exit 1
}

system_call_lists() {
    # A changed list shows that a module update or a new Go release changed what the generator prints.
    (cd generator && go build -o "$work/bin/" ./go-system-calls ./allowed-system-calls)
    for command in . subreaper connection-limiter outbound-proxy; do
        mkdir -p "$work/lists/$command"
        for architecture in $architectures; do
            (cd init && GOARCH=$architecture "$work/bin/go-system-calls" ./$command > "$work/lists/$command/$architecture.list")
            diff --unified generator/init-system-calls/$command/$architecture.list "$work/lists/$command/$architecture.list" ||
                stale_lists
            "$work/bin/allowed-system-calls" $architecture generator/init-system-calls/$command/$architecture.list > "$work/lists/$command/$architecture.json"
            diff --unified generator/init-system-calls/$command/$architecture.json "$work/lists/$command/$architecture.json" ||
                stale_lists
        done
    done
}

init_test_binary() {
    (cd init && go build -o "$work/commands/" ./... && go test -c -o "$work/commands/init.test" . &&
        go test -c -o "$work/commands/packet-filter.test" ./packet-filter)
}

unprivileged_checks() {
    cd "$work/repository"
    for module in init generator; do
        (cd $module && go get -u -t ./... && go mod tidy)
    done
    in_parallel "module_checks init" "module_checks generator" standard_library_check system_call_lists init_test_binary
}
export -f unprivileged_checks in_parallel module_checks standard_library_check system_call_lists stale_lists init_test_binary
setpriv --reuid=nobody --regid=nobody --clear-groups --no-new-privs env -u GOPATH -u GOCACHE -u GOMODCACHE -u XDG_CACHE_HOME HOME="$work/home" TMPDIR="$work/tmp" SHELL=/bin/bash bash -euo pipefail -c unprivileged_checks

# The init's tests that make a PID namespace skip without user 0 or without the commands beside the test
# binary, and the packet filter's skip without CAP_BPF, as does the one of access to a restricted address. They run here with all, and a skip fails the check.
cd "$work/repository/init"
# Fedora mounts /tmp with nosuid, and a test executes a set-group-ID binary from TMPDIR.
export TMPDIR="$work/tmp"
"$work/commands/init.test" -test.v | tee "$work/root-tests.log"
"$work/commands/packet-filter.test" -test.v | tee -a "$work/root-tests.log"
if grep -e '--- SKIP' "$work/root-tests.log"; then
    exit 1
fi
