#!/usr/bin/env bash
# Build an crban operator .deb inside Docker for a chosen OS suite.
# Artifact lands in target/debian/ on the host (host uid/gid ownership).
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

BASE_IMAGE="${1:-ubuntu:26.04}"
OUT_DIR="${ROOT}/target/debian"
DOCKERFILE="${ROOT}/docker/Dockerfile.deb"
# Keep defaults in sync with docker/Dockerfile.deb ARG defaults,
# .github/workflows/ci.yml (cargo-deb pin), and README native install.
RUST_VERSION="${RUST_VERSION:-1.97.0}"
CARGO_DEB_VERSION="${CARGO_DEB_VERSION:-3.7.0}"

usage() {
  cat <<'EOF'
Usage: ./docker/build-deb.sh [BASE_IMAGE]

Build crban_*.deb for BASE_IMAGE (default: ubuntu:26.04).

Default / CI suite: ubuntu:26.04
Optional suite targets (best-effort): ubuntu:24.04, ubuntu:22.04, debian:bookworm

Environment overrides (optional):
  RUST_VERSION         (default: 1.97.0)
  CARGO_DEB_VERSION    (default: 3.7.0; keep in sync with Dockerfile/CI/README)

Writes a fresh artifact to target/debian/ with your user ownership
(previous crban_*.deb files are replaced only after a successful extract).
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

if ! command -v docker >/dev/null 2>&1; then
  echo "error: docker is required but not found in PATH" >&2
  exit 1
fi

# Sanitize for image tag: ubuntu:26.04 -> ubuntu-26.04
TAG_SUFFIX="$(printf '%s' "${BASE_IMAGE}" | tr ':/' '--' | tr -c 'A-Za-z0-9._-' '-')"
IMAGE="crban-deb-builder:${TAG_SUFFIX}"

mkdir -p "${OUT_DIR}"
HOST_UID="$(id -u)"
HOST_GID="$(id -g)"

echo "==> Building ${IMAGE} (BASE_IMAGE=${BASE_IMAGE}, RUST_VERSION=${RUST_VERSION}, CARGO_DEB_VERSION=${CARGO_DEB_VERSION})"
DOCKER_BUILDKIT=1 docker build \
  --build-arg "BASE_IMAGE=${BASE_IMAGE}" \
  --build-arg "RUST_VERSION=${RUST_VERSION}" \
  --build-arg "CARGO_DEB_VERSION=${CARGO_DEB_VERSION}" \
  -f "${DOCKERFILE}" \
  -t "${IMAGE}" \
  "${ROOT}"

# Extract into a temp dir first so a failed docker run keeps prior crban_*.deb.
EXTRACT_DIR="${OUT_DIR}/.extract-$$"
cleanup_extract() {
  rm -rf "${EXTRACT_DIR}"
}
trap cleanup_extract EXIT

mkdir -p "${EXTRACT_DIR}"

echo "==> Extracting .deb to ${OUT_DIR}"
docker run --rm \
  -v "${EXTRACT_DIR}:/host-out" \
  "${IMAGE}" \
  bash -c "cp -a /out/*.deb /host-out/ && chown ${HOST_UID}:${HOST_GID} /host-out/*.deb"

shopt -s nullglob
NEW_DEBS=("${EXTRACT_DIR}"/crban_*.deb)
if ((${#NEW_DEBS[@]} == 0)); then
  echo "error: no crban_*.deb produced under ${EXTRACT_DIR}" >&2
  exit 1
fi

# Replace only after a successful extract.
for stale in "${OUT_DIR}"/crban_*.deb; do
  rm -f "${stale}"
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
