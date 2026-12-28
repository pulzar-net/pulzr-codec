#!/bin/sh
# The conformance gate: the SDK's worked packages and its templates, built by
# pulzr-pkg, each run through `pulzr-pkg test` (pulzr_host) and
# `pulzr-package-host test`, and the two hosts' answers and metering compared
# case by case.
#
#   package-host/conformance/run.sh <pulzr-package-sdk checkout> <pulzr-package-host binary>
#
# With the Python binding installed (pulzr_package_host), its answers are
# compared to pulzr_host's too.
set -eu
sdk=$(cd "$1" && pwd)
bin=$(cd "$(dirname "$2")" && pwd)/$(basename "$2")
here=$(cd "$(dirname "$0")" && pwd)
work=${RUNNER_TEMP:-${TMPDIR:-/tmp}}/package-host-conformance
rm -rf "$work"
mkdir -p "$work"

packages=""
for p in "$sdk"/examples/*/; do
  p=${p%/}
  for m in gateway.json driver.json integration.json; do
    [ -f "$p/$m" ] && packages="$packages $p"
  done
done
for t in "$sdk"/python/pulzr_pkg/templates/*/; do
  kind=$(basename "$t")
  (cd "$work" && pulzr-pkg new "$kind" "t-$kind" >/dev/null)
  sed -i.bak "s|^pulzr-package = .*|pulzr-package = { path = \"$sdk/guest\" }|" "$work/t-$kind/Cargo.toml"
  packages="$packages $work/t-$kind"
done

for p in $packages; do
  name=$(basename "$p")
  echo "== $name"
  (cd "$p" && pulzr-pkg build >/dev/null && pulzr-pkg test)
  (cd "$p" && "$bin" test --dump "$work/$name.rust.jsonl")
  python3 -I "$here/pulzr_host_dump.py" "$p" "$work/$name.python.jsonl"
  python3 -I "$here/compare.py" "$work/$name.python.jsonl" "$work/$name.rust.jsonl"
  if python3 -I -c 'import pulzr_package_host' 2>/dev/null; then
    python3 -I "$here/pulzr_host_dump.py" "$p" "$work/$name.binding.jsonl" pulzr_package_host
    python3 -I "$here/compare.py" "$work/$name.python.jsonl" "$work/$name.binding.jsonl"
  fi
done
echo "$packages" > "$work/packages"
