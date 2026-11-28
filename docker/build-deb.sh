#!/usr/bin/env bash
# Build an crban operator .deb inside Docker for a chosen OS suite.
# Artifact lands in target/debian/ on the host (host uid/gid ownership).
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

BASE_IMAGE="${1:-ubuntu:26.04}"
PLATFORM="${PLATFORM:-}"
OUT_DIR="${ROOT}/target/debian"
DOCKERFILE="${ROOT}/docker/Dockerfile.deb"
# Keep defaults in sync with docker/Dockerfile.deb ARG defaults,
# .github/workflows/ci.yml (cargo-deb pin), and README native install.
RUST_VERSION="${RUST_VERSION:-1.100.1}"
CARGO_DEB_VERSION="${CARGO_DEB_VERSION:-3.7.0}"
# Cargo parallel jobs inside the builder (default 10, hard cap 10).
CARGO_BUILD_JOBS="${CARGO_BUILD_JOBS:-10}"

usage() {
  cat <<'EOF'
Usage: ./docker/build-deb.sh [BASE_IMAGE]

Build crban_*.deb for BASE_IMAGE (default: ubuntu:26.04).

Default / CI suite: ubuntu:26.04
Optional suite targets (best-effort): ubuntu:24.04, ubuntu:22.04, debian:bookworm, debian:trixie

Environment overrides (optional):
  PLATFORM             Docker platform (e.g. linux/arm64, linux/amd64); omit for host arch
  CARGO_BUILD_JOBS     Cargo -j jobs in the builder (default 10, max 10)
  RUST_VERSION         (default: 1.100.1)
  CARGO_DEB_VERSION    (default: 3.7.0; keep in sync with Dockerfile/CI/README)

Writes a fresh artifact to target/debian/ with your user ownership
(stale crban_*.deb files for the same architecture are replaced only after
a successful extract; other architectures are left in place).
Does not run the privileged integration/Valgrind suite.

If docker pull/build fails resolving ubuntu:26.04, the tag may be missing on
your registry (Docker Hub lag or mirror); try an explicit digest or wait.
CI uses GitHub's ubuntu-26.04 runner image, which is separate from Hub tags.
EOF
}

if [[ "${1:-}" == "-h" || "${1:-}" == "--help" ]]; then
  usage
  exit 0
fi

case "${BASE_IMAGE}" in
  *:latest | latest | *:rolling | rolling | debian:sid | debian:unstable | ubuntu:devel)
    echo "error: refuse rolling/latest base image '${BASE_IMAGE}'" >&2
    echo "Pick an explicit suite tag (e.g. ubuntu:26.04, debian:bookworm)." >&2
    exit 1
    ;;
esac

EXPECTED_DEB_ARCH=""
if [[ -n "${PLATFORM}" ]]; then
  case "${PLATFORM}" in
    linux/arm64) EXPECTED_DEB_ARCH="arm64" ;;
    linux/amd64) EXPECTED_DEB_ARCH="amd64" ;;
    *)
      echo "error: unsupported PLATFORM '${PLATFORM}' (use linux/arm64 or linux/amd64)" >&2
      exit 1
      ;;
  esac
fi

if ! [[ "${CARGO_BUILD_JOBS}" =~ ^[1-9][0-9]*$ ]]; then
  echo "error: CARGO_BUILD_JOBS must be a positive integer (got '${CARGO_BUILD_JOBS}')" >&2
  exit 1
fi
if ((CARGO_BUILD_JOBS > 10)); then
  echo "error: CARGO_BUILD_JOBS=${CARGO_BUILD_JOBS} exceeds max 10" >&2
  exit 1
fi

if ! command -v docker >/dev/null 2>&1; then
  echo "error: docker is required but not found in PATH" >&2
  exit 1
fi

# Sanitize for image tag: ubuntu:26.04 -> ubuntu-26.04
TAG_SUFFIX="$(printf '%s' "${BASE_IMAGE}" | tr ':/' '--' | tr -c 'A-Za-z0-9._-' '-')"
if [[ -n "${PLATFORM}" ]]; then
  PLATFORM_TOKEN="$(printf '%s' "${PLATFORM}" | tr ':/' '--' | tr -c 'A-Za-z0-9._-' '-')"
  TAG_SUFFIX="${TAG_SUFFIX}-${PLATFORM_TOKEN}"
fi
IMAGE="crban-deb-builder:${TAG_SUFFIX}"

mkdir -p "${OUT_DIR}"
HOST_UID="$(id -u)"
HOST_GID="$(id -g)"

BUILD_LOG="BASE_IMAGE=${BASE_IMAGE}, RUST_VERSION=${RUST_VERSION}, CARGO_DEB_VERSION=${CARGO_DEB_VERSION}, CARGO_BUILD_JOBS=${CARGO_BUILD_JOBS}"
if [[ -n "${PLATFORM}" ]]; then
  BUILD_LOG="${BUILD_LOG}, PLATFORM=${PLATFORM}"
fi
echo "==> Building ${IMAGE} (${BUILD_LOG})"

build_cmd=(
  docker build
  --build-arg "BASE_IMAGE=${BASE_IMAGE}"
  --build-arg "RUST_VERSION=${RUST_VERSION}"
  --build-arg "CARGO_DEB_VERSION=${CARGO_DEB_VERSION}"
  --build-arg "CARGO_BUILD_JOBS=${CARGO_BUILD_JOBS}"
  -f "${DOCKERFILE}"
  -t "${IMAGE}"
)
if [[ -n "${PLATFORM}" ]]; then
  build_cmd+=(--platform "${PLATFORM}")
fi
build_cmd+=("${ROOT}")
DOCKER_BUILDKIT=1 "${build_cmd[@]}"

# Extract into a temp dir first so a failed docker run keeps prior crban_*.deb.
EXTRACT_DIR="${OUT_DIR}/.extract-$$"
cleanup_extract() {
  rm -rf "${EXTRACT_DIR}"
}
trap cleanup_extract EXIT

mkdir -p "${EXTRACT_DIR}"

echo "==> Extracting .deb to ${OUT_DIR}"
DOCKER_RUN_ARGS=(docker run --rm)
if [[ -n "${PLATFORM}" ]]; then
  DOCKER_RUN_ARGS+=(--platform "${PLATFORM}")
fi
DOCKER_RUN_ARGS+=(
  -v "${EXTRACT_DIR}:/host-out"
  "${IMAGE}"
  bash -c "$(cat <<EOF
set -euo pipefail
shopt -s nullglob
EXPECTED_DEB_ARCH='${EXPECTED_DEB_ARCH}'
for deb in /out/*.deb; do
  arch=\$(dpkg-deb -f "\$deb" Architecture)
  if [[ -n "\${EXPECTED_DEB_ARCH}" && "\$arch" != "\${EXPECTED_DEB_ARCH}" ]]; then
    echo "error: \${deb} has Architecture=\${arch}, expected \${EXPECTED_DEB_ARCH}" >&2
    exit 1
  fi
  cp -a "\$deb" /host-out/
done
if ! compgen -G '/host-out/*.deb' >/dev/null; then
  echo "error: no .deb copied from /out to /host-out" >&2
  exit 1
fi
chown ${HOST_UID}:${HOST_GID} /host-out/*.deb
EOF
)"
)
"${DOCKER_RUN_ARGS[@]}"

shopt -s nullglob
NEW_DEBS=("${EXTRACT_DIR}"/crban_*.deb)
if ((${#NEW_DEBS[@]} == 0)); then
  echo "error: no crban_*.deb produced under ${EXTRACT_DIR}" >&2
  exit 1
fi

declare -A NEW_ARCHES=()
for deb in "${NEW_DEBS[@]}"; do
  deb_name="$(basename "${deb}")"
  if [[ "${deb_name}" =~ _([^.]+)\.deb$ ]]; then
    NEW_ARCHES["${BASH_REMATCH[1]}"]=1
  else
    echo "error: cannot parse Debian architecture from '${deb_name}'" >&2
    exit 1
  fi
done

# Replace only after a successful extract; scope stale removal to built arch(es).
for stale in "${OUT_DIR}"/crban_*.deb; do
  stale_name="$(basename "${stale}")"
  if [[ "${stale_name}" =~ _([^.]+)\.deb$ ]]; then
    stale_arch="${BASH_REMATCH[1]}"
    if [[ -n "${NEW_ARCHES[${stale_arch}]:-}" ]]; then
      rm -f "${stale}"
    fi
  fi
done
for deb in "${NEW_DEBS[@]}"; do
  mv -f "${deb}" "${OUT_DIR}/"
done

DEB_FILES=("${OUT_DIR}"/crban_*.deb)
if ((${#DEB_FILES[@]} == 0)); then
  echo "error: no crban_*.deb in ${OUT_DIR} after replace" >&2
  exit 1
fi

echo "==> Built:"
for deb in "${DEB_FILES[@]}"; do
  ls -lh "${deb}"
done
