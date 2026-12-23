#!/usr/bin/env bash
# Builds the Linux binaries of the commit checked out in the pinned image of build/Dockerfile.
#
#   scripts/build-reproducible.sh [--verify] [<output dir>]
#
# Writes snitchhikerd, snitchhiker-remote, snitchhiker-relay and snitchhiker-ui, with their SHA256SUMS, to the output
# directory (out/reproducible by default). --verify builds them a second time in the same image, from a clean copy at
# another path and with no crate cached, and fails if a byte differs: the second build is then left in differs/ there.
# SNITCHHIKER_BINS limits the binaries; SNITCHHIKER_VERSION_SUFFIX is part of the daemon's and snitchhiker-remote's
# version, as in every build. Uses vk (virtkit, a microVM) if there is one, or Docker with BuildKit
# (SNITCHHIKER_BUILDER=docker forces it): in CI or in a VM of e2e/, not on a development machine.
set -euo pipefail

verify=
if [[ ${1:-} == --verify ]]; then
  verify=1
  shift
fi
if [[ $# -gt 1 || ${1:-} == -* ]]; then
  sed -n '4s/^# *//p' "$0" >&2
  exit 2
fi
out=$(realpath -m "${1:-$(dirname "$0")/../out/reproducible}")
cd "$(dirname "$0")/.."

read -r -d "" -a bins <<<"${SNITCHHIKER_BINS:-snitchhikerd snitchhiker-remote snitchhiker-relay snitchhiker-ui}" || true
packages=()
for bin in "${bins[@]}"; do
  case "${bin}" in
    snitchhikerd) packages+=(snitchhiker-daemon) ;;
    snitchhiker-remote) packages+=(snitchhiker-bridge) ;;
    snitchhiker-relay | snitchhiker-ui) packages+=("${bin}") ;;
    *) echo "unknown binary: ${bin}" >&2 && exit 2 ;;
  esac
done
[[ ${#bins[@]} -gt 0 ]] || { echo "no binary to build" >&2 && exit 2; }

commit=$(git rev-parse HEAD)
[[ -z $(git status --porcelain) ]] || echo "note: changes that aren't committed are not built" >&2
builder=${SNITCHHIKER_BUILDER:-$(command -v vk >/dev/null && echo vk || echo docker)}
[[ ${builder} == vk || ${builder} == docker ]] || { echo "unknown builder: ${builder}" >&2 && exit 2; }
if [[ ${builder} == docker ]]; then
  image=$(git archive "${commit}" build/Dockerfile rust-toolchain.toml | docker build -q -f build/Dockerfile -)
fi

# Runs in the image, in the sources: builds each of the packages given.
# shellcheck disable=SC2016
inside='
set -euo pipefail
target=$(uname -m)-unknown-linux-gnu
export CARGO_HOME=$PWD/target/cargo-home
export RUSTFLAGS="--remap-path-prefix=$PWD=/src --remap-path-prefix=$CARGO_HOME=/cargo"
export CFLAGS="-ffile-prefix-map=$PWD=/src -ffile-prefix-map=$CARGO_HOME=/cargo"
export CXXFLAGS=$CFLAGS
# ahash (in the app, for X11 input methods) takes keys that const-random draws at build time: from this seed instead.
export CONST_RANDOM_SEED=snitchhiker
for package; do
  # One at a time, as features of one would reach the others: a binary is the same whichever are built.
  cargo build --locked --profile dist --target "$target" -p "$package"
done
mv "target/$target/dist" target/built
'

# build <dir> <path>: builds the commit from a fresh copy in <dir>, which the image sees at <path>, into
# <dir>/target/built.
build() {
  local sources=$1 path=$2
  mkdir -p "${sources}"
  git archive "${commit}" | tar -x -C "${sources}"
  if [[ ${builder} == vk ]]; then
    vk run -q --file "${sources}/build/Dockerfile" --context "${sources}" --net \
      --cpus "${SNITCHHIKER_BUILD_CPUS:-host}" --mem "${SNITCHHIKER_BUILD_MEMORY:-8G}" \
      --env HOME=/tmp --env SOURCE_DATE_EPOCH=0 \
      --env SNITCHHIKER_VERSION_SUFFIX="${SNITCHHIKER_VERSION_SUFFIX:-}" \
      -v "${sources}:${path}" -- bash -c "cd ${path} || exit"$'\n'"${inside}" build "${packages[@]}"
    return
  fi
  docker run --rm --user "$(id -u):$(id -g)" -e HOME=/tmp -e SOURCE_DATE_EPOCH=0 \
    -e SNITCHHIKER_VERSION_SUFFIX="${SNITCHHIKER_VERSION_SUFFIX:-}" \
    -v "${sources}:${path}" -w "${path}" "${image}" bash -c "${inside}" build "${packages[@]}"
}

mkdir -p target
work=$(mktemp -d "${PWD}/target/reproducible.XXXXXX")
trap 'rm -rf "${work}"' EXIT
build "${work}/1" /work
(cd "${work}/1/target/built" && sha256sum "${bins[@]}") >"${work}/SHA256SUMS"
mkdir -p "${out}"
# One at a time in an output directory. SHA256SUMS is only there with all the binaries it lists.
exec {lock}<"${out}"
flock -n "${lock}" || { echo "another build is writing to ${out}" >&2 && exit 1; }
rm -rf "${out}/SHA256SUMS" "${out}/differs"
for bin in "${bins[@]}"; do
  install -T -m 755 "${work}/1/target/built/${bin}" "${out}/${bin}"
done
install -T -m 644 "${work}/SHA256SUMS" "${out}/SHA256SUMS"
cat "${work}/SHA256SUMS"
[[ -n ${verify} ]] || exit 0

rm -rf "${work}/1"
# Without the lock: what a build leaves running would hold it.
(exec {lock}<&- && build "${work}/2" /somewhere/else)
if ! (cd "${work}/2/target/built" && sha256sum -c "${work}/SHA256SUMS"); then
  mkdir -p "${out}/differs"
  for bin in "${bins[@]}"; do
    install -T -m 755 "${work}/2/target/built/${bin}" "${out}/differs/${bin}"
  done
  echo "not reproducible: the second build is in ${out}/differs" >&2
  exit 1
fi
echo "reproducible: both builds are the same"
