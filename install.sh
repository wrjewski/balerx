#!/bin/sh
# Install the balerx CLI for the current user. No admin rights.
# Internal tests set BALERX_INSTALL_LIB=1 and call balerx_target.
set -eu

balerx_target() {
  os=${BALERX_INSTALL_OS:-$(uname -s)}
  arch=${BALERX_INSTALL_ARCH:-$(uname -m)}
  case "$os" in
    Linux | linux) os_name=linux ;;
    Darwin | macOS | macos) os_name=darwin ;;
    MINGW* | MSYS* | CYGWIN* | Windows | windows) os_name=windows ;;
    *)
      echo "Unsupported operating system: $os" >&2
      return 1
      ;;
  esac
  case "$arch" in
    x86_64 | amd64 | AMD64 | x64) arch_name=x86_64 ;;
    aarch64 | arm64 | ARM64) arch_name=aarch64 ;;
    *)
      echo "Unsupported architecture: $arch" >&2
      return 1
      ;;
  esac
  case "$os_name" in
    # Public releases are GNU for both Linux architectures. See wrjewski/balerx release.yml.
    linux) echo "${arch_name}-unknown-linux-gnu" ;;
    darwin) echo "${arch_name}-apple-darwin" ;;
    windows) echo "${arch_name}-pc-windows-msvc" ;;
  esac
}

balerx_asset() {
  target=$1
  case "$target" in
    *windows*) echo "balerx-${target}.zip" ;;
    *) echo "balerx-${target}.tar.gz" ;;
  esac
}

# Git Bash, MSYS, and Cygwin download the Windows zip. The installed file keeps
# the .exe suffix so the shell can execute it.
balerx_install_name() {
  os=${BALERX_INSTALL_OS:-$(uname -s)}
  case "$os" in
    MINGW* | MSYS* | CYGWIN* | Windows | windows)
      printf '%s\n' 'balerx.exe'
      ;;
    *)
      printf '%s\n' 'balerx'
      ;;
  esac
}

balerx_install_dest() {
  if [ -z "${HOME:-}" ]; then
    echo "HOME is not set. Set HOME before installing so balerx can be placed in ~/.local/bin." >&2
    return 1
  fi
  case "$HOME" in
    /* | [A-Za-z]:/* | [A-Za-z]:\\*) ;;
    *)
      echo "HOME is not an absolute path: ${HOME}" >&2
      return 1
      ;;
  esac
  printf '%s\n' "${HOME}/.local/bin"
}

# Public installs always come from this repository. BALERX_REPO and
# BALERX_RELEASE_BASE_URL are ignored so a caller cannot retarget the download.
BALERX_PUBLIC_REPO=wrjewski/balerx

# The whole value must be vX.Y.Z or X.Y.Z. A newline or any other character fails,
# including a value whose first line looks like a version.
balerx_version_ok() {
  version=$1
  case "$version" in
    v*) version=${version#v} ;;
  esac
  case "$version" in
    *[!0-9.]*) return 1 ;;
    '') return 1 ;;
  esac
  old_ifs=$IFS
  IFS=.
  set -f
  # Intentional split on dots.
  # shellcheck disable=SC2086
  set -- $version
  set +f
  IFS=$old_ifs
  [ "$#" -eq 3 ] || return 1
  [ -n "$1" ] && [ -n "$2" ] && [ -n "$3" ] || return 1
  case "$1$2$3" in
    *[!0-9]*) return 1 ;;
  esac
  return 0
}

balerx_cosign_identity() {
  tag=$1
  balerx_version_ok "$tag" || return 1
  case "$tag" in
    v*) ;;
    *) return 1 ;;
  esac
  escaped=$(printf '%s' "$tag" | sed 's/\./\\./g')
  printf '^https://github.com/%s/\\.github/workflows/release\\.yml@refs/tags/%s$\n' "$BALERX_PUBLIC_REPO" "$escaped"
}

balerx_entry_confined() {
  entry=$1
  [ -n "$entry" ] || return 1
  case "$entry" in
    /* | \\* | [A-Za-z]:*) return 1 ;;
  esac
  case "$entry" in
    *\\*) return 1 ;;
  esac
  old_ifs=$IFS
  IFS=/
  set -f
  # Intentional split on /.
  # shellcheck disable=SC2086
  set -- $entry
  set +f
  IFS=$old_ifs
  for part in "$@"; do
    if [ "$part" = ".." ]; then
      return 1
    fi
  done
  return 0
}

balerx_reject_archive_entries() {
  list=$1
  while IFS= read -r entry || [ -n "$entry" ]; do
    [ -n "$entry" ] || continue
    if ! balerx_entry_confined "$entry"; then
      echo "Archive entry is not confined to the install directory: ${entry}" >&2
      return 1
    fi
  done < "$list"
}

balerx_warn_ignored_overrides() {
  if [ -z "${BALERX_REPO:-}${BALERX_GITHUB_REPO:-}${BALERX_RELEASE_BASE_URL:-}" ]; then
    return 0
  fi
  echo "WARNING: A download override is set, but this installer ignores it." >&2
  if [ -n "${BALERX_RELEASE_BASE_URL:-}" ]; then
    echo "WARNING: BALERX_RELEASE_BASE_URL is set. It cannot retarget downloads." >&2
  fi
  echo "WARNING: BALERX_REPO, BALERX_GITHUB_REPO, and BALERX_RELEASE_BASE_URL are ignored. Downloads come only from https://github.com/wrjewski/balerx/releases/." >&2
}

# Compare dotted versions as major.minor (extra segments ignored). True when $1 >= $2.
balerx_version_ge() {
  have=$1
  need=$2
  have_maj=${have%%.*}
  have_rest=${have#*.}
  if [ "$have_rest" = "$have" ]; then
    have_min=0
  else
    have_min=${have_rest%%.*}
  fi
  need_maj=${need%%.*}
  need_rest=${need#*.}
  if [ "$need_rest" = "$need" ]; then
    need_min=0
  else
    need_min=${need_rest%%.*}
  fi
  case "$have_maj$have_min$need_maj$need_min" in
    *[!0-9]*) return 1 ;;
  esac
  [ "$have_maj" -gt "$need_maj" ] && return 0
  [ "$have_maj" -lt "$need_maj" ] && return 1
  [ "$have_min" -ge "$need_min" ]
}

# Print musl, glibc:X.Y, or unknown. BALERX_TEST_LIBC overrides detection in tests.
balerx_linux_libc() {
  if [ -n "${BALERX_TEST_LIBC:-}" ]; then
    printf '%s\n' "$BALERX_TEST_LIBC"
    return 0
  fi
  for loader in /lib/ld-musl-x86_64.so.1 /lib/ld-musl-aarch64.so.1 /usr/lib/ld-musl-x86_64.so.1 /usr/lib/ld-musl-aarch64.so.1; do
    if [ -e "$loader" ]; then
      printf 'musl\n'
      return 0
    fi
  done
  ldd_out=$(ldd --version 2>&1 || true)
  case "$ldd_out" in
    *musl*)
      printf 'musl\n'
      return 0
      ;;
  esac
  gc=$(getconf GNU_LIBC_VERSION 2>/dev/null || true)
  case "$gc" in
    glibc\ [0-9]*)
      printf 'glibc:%s\n' "${gc#glibc }"
      return 0
      ;;
  esac
  ver=$(printf '%s\n' "$ldd_out" | sed -n '1s/.* \([0-9][0-9]*\.[0-9][0-9]*\).*/\1/p')
  if [ -n "$ver" ]; then
    printf 'glibc:%s\n' "$ver"
    return 0
  fi
  printf 'unknown\n'
}

balerx_linux_unsupported_message() {
  echo "Prebuilt Linux releases are GNU binaries and need glibc 2.38 or newer." >&2
  echo "Supported: Ubuntu 24.04+, Debian 13+, Fedora 39+." >&2
  echo "Not supported: Ubuntu 22.04, Debian 12, RHEL / Rocky / AlmaLinux 9, Amazon Linux 2023, Alpine (musl)." >&2
  echo "Use a supported distribution, or build locally with cargo. See https://github.com/wrjewski/balerx#install" >&2
}

# Fail before download when Linux is musl or glibc older than 2.38.
balerx_linux_preflight() {
  os=${BALERX_INSTALL_OS:-$(uname -s)}
  case "$os" in
    Linux | linux) ;;
    *) return 0 ;;
  esac
  libc=$(balerx_linux_libc)
  case "$libc" in
    musl)
      echo "This Linux machine uses musl (Alpine or a musl-based distro)." >&2
      balerx_linux_unsupported_message
      return 1
      ;;
    glibc:*)
      ver=${libc#glibc:}
      if balerx_version_ge "$ver" 2.38; then
        return 0
      fi
      echo "This Linux machine has glibc ${ver}, which is older than 2.38." >&2
      balerx_linux_unsupported_message
      return 1
      ;;
    *)
      echo "WARNING: Could not determine the C library. Prebuilt Linux binaries need glibc 2.38 or newer and do not run on Alpine (musl)." >&2
      return 0
      ;;
  esac
}

balerx_release_base() {
  if [ -n "${BALERX_VERSION:-}" ]; then
    if ! balerx_version_ok "$BALERX_VERSION"; then
      echo "BALERX_VERSION must be a release version like 1.2.3 or v1.2.3." >&2
      return 1
    fi
    version=${BALERX_VERSION#v}
    printf 'https://github.com/%s/releases/download/v%s\n' "$BALERX_PUBLIC_REPO" "$version"
    return 0
  fi
  printf 'https://github.com/%s/releases/latest/download\n' "$BALERX_PUBLIC_REPO"
}

balerx_latest_tag() {
  latest_url="https://github.com/${BALERX_PUBLIC_REPO}/releases/latest"
  err=$(mktemp)
  curl_status=0
  effective=$(curl --location --silent --show-error --output /dev/null --write-out '%{http_code} %{url_effective}' "$latest_url" 2>"$err") || curl_status=$?
  http_code=${effective%% *}
  url_effective=${effective#* }
  if [ "$http_code" = "404" ]; then
    rm -f "$err"
    echo "No Balerx Gate release was found (HTTP 404)." >&2
    echo "The latest tag may be missing: ${latest_url}" >&2
    return 1
  fi
  if [ "$curl_status" -ne 0 ] || [ -z "$http_code" ] || [ "$http_code" = "000" ]; then
    echo "Download failed for ${latest_url}. Check the network connection and try again." >&2
    if [ -s "$err" ]; then
      cat "$err" >&2
    fi
    rm -f "$err"
    return 1
  fi
  rm -f "$err"
  if [ "$http_code" != "200" ]; then
    echo "Download failed for ${latest_url} (HTTP ${http_code})." >&2
    return 1
  fi
  tag=${url_effective##*/}
  if ! balerx_version_ok "$tag"; then
    echo "The latest release tag is not a version: ${tag}" >&2
    return 1
  fi
  printf '%s\n' "$tag"
}

# Download one release file. 404, a transport failure, and any other HTTP status
# each print their own error. A failed download removes the partial file.
balerx_download() {
  url=$1
  dest=$2
  release_tag=$3
  err=$(mktemp)
  curl_status=0
  http_code=$(curl --location --silent --show-error --output "$dest" --write-out '%{http_code}' "$url" 2>"$err") || curl_status=$?
  if [ "$http_code" = "404" ]; then
    rm -f "$dest" "$err"
    echo "No Balerx Gate release was found for ${release_tag} (HTTP 404)." >&2
    echo "The tag may be missing, or the file is not attached to that release: ${url}" >&2
    return 1
  fi
  if [ "$curl_status" -ne 0 ] || [ -z "$http_code" ] || [ "$http_code" = "000" ]; then
    rm -f "$dest"
    echo "Download failed for ${url}. Check the network connection and try again." >&2
    if [ -s "$err" ]; then
      cat "$err" >&2
    fi
    rm -f "$err"
    return 1
  fi
  rm -f "$err"
  if [ "$http_code" != "200" ]; then
    rm -f "$dest"
    echo "Download failed for ${url} (HTTP ${http_code})." >&2
    return 1
  fi
  return 0
}

balerx_print_cosign_hint() {
  base=$1
  identity=$2
  echo "Verify the release signature with cosign:" >&2
  printf '  curl -fsSL %s/SHA256SUMS.bundle -o SHA256SUMS.bundle\n' "$base" >&2
  printf "  cosign verify-blob --bundle SHA256SUMS.bundle --certificate-oidc-issuer https://token.actions.githubusercontent.com --certificate-identity-regexp '%s' SHA256SUMS\n" "$identity" >&2
}

# Check SHA256SUMS with keyless cosign, or the archive with gh, when one is installed.
# A missing verifier prints a warning and the cosign command. A failed verification stops the install.
# Checksum verification has already succeeded before this runs.
balerx_verify_signature() {
  base=$1
  archive=$2
  tag=$3
  identity=$(balerx_cosign_identity "$tag") || return 1
  cert_identity="https://github.com/${BALERX_PUBLIC_REPO}/.github/workflows/release.yml@refs/tags/${tag}"
  if command -v cosign >/dev/null 2>&1; then
    if ! curl --fail --location --silent --show-error "${base}/SHA256SUMS.bundle" --output SHA256SUMS.bundle; then
      echo "cosign is installed, but SHA256SUMS.bundle was not downloaded." >&2
      return 1
    fi
    cosign verify-blob \
      --bundle SHA256SUMS.bundle \
      --certificate-oidc-issuer "https://token.actions.githubusercontent.com" \
      --certificate-identity-regexp "$identity" \
      SHA256SUMS
    return $?
  fi
  if command -v gh >/dev/null 2>&1 && gh attestation verify --help >/dev/null 2>&1; then
    gh_status=0
    GH_PROMPT_DISABLED=1 gh attestation verify "$archive" \
      --repo "$BALERX_PUBLIC_REPO" \
      --signer-workflow "${BALERX_PUBLIC_REPO}/.github/workflows/release.yml" \
      --source-ref "refs/tags/${tag}" \
      --cert-identity "$cert_identity" || gh_status=$?
    echo "cosign is not installed." >&2
    balerx_print_cosign_hint "$base" "$identity"
    return "$gh_status"
  fi
  echo "WARNING: SHA256SUMS matched, but the release signature was not checked. Install cosign, or install gh with 'gh attestation verify', to verify wrjewski/balerx releases." >&2
  echo "cosign is not installed." >&2
  balerx_print_cosign_hint "$base" "$identity"
  return 0
}

balerx_reject_tar_types() {
  list=$1
  while IFS= read -r line || [ -n "$line" ]; do
    [ -n "$line" ] || continue
    kind=$(printf '%s' "$line" | cut -c1)
    case "$kind" in
      -|d) ;;
      *)
        echo "Archive entry is a link or special file: ${line}" >&2
        return 1
        ;;
    esac
    case "$line" in
      *" -> "*|*" link to "*)
        echo "Archive entry is a link: ${line}" >&2
        return 1
        ;;
    esac
  done < "$list"
}

# Zip symlink mode is 0120000. zipinfo prints that as octal 12xxxx.
balerx_reject_zip_types() {
  archive=$1
  list=$2
  unzip -Z -v "$archive" > "$list" || return 1
  while IFS= read -r line || [ -n "$line" ]; do
    case "$line" in
      *"Unix file attributes ("*)
        mode=${line#*attributes (}
        mode=${mode%% *}
        kind=$(printf '%s' "$mode" | cut -c1-2)
        case "$kind" in
          10|04|00) ;;
          *)
            echo "Archive entry is a link or special file (mode ${mode})." >&2
            return 1
            ;;
        esac
        ;;
    esac
  done < "$list"
}

balerx_regular_inside() {
  file=$1
  root=$2
  [ -e "$file" ] || return 1
  [ -L "$file" ] && return 1
  [ -f "$file" ] || return 1
  root_phys=$(cd "$root" && pwd -P) || return 1
  file_dir=$(dirname "$file")
  file_phys=$(cd "$file_dir" && pwd -P) || return 1
  case "${file_phys}/$(basename "$file")" in
    "${root_phys}/"*) return 0 ;;
    *) return 1 ;;
  esac
}

balerx_extract_archive() {
  archive=$1
  dest=$2
  list=$(mktemp)
  case "$archive" in
    *.zip)
      unzip -Z -1 "$archive" > "$list" || { rm -f "$list"; return 1; }
      balerx_reject_archive_entries "$list" || { rm -f "$list"; return 1; }
      balerx_reject_zip_types "$archive" "$list" || { rm -f "$list"; return 1; }
      rm -f "$list"
      unzip -q "$archive" -d "$dest"
      ;;
    *)
      tar -tzf "$archive" > "$list" || { rm -f "$list"; return 1; }
      balerx_reject_archive_entries "$list" || { rm -f "$list"; return 1; }
      tar -tvzf "$archive" > "$list" || { rm -f "$list"; return 1; }
      balerx_reject_tar_types "$list" || { rm -f "$list"; return 1; }
      rm -f "$list"
      tar --extract --gzip --file "$archive" --directory "$dest"
      ;;
  esac
}

# Banner art matches balerx-cli banner.rs. The printed version is the release tag
# being installed. Pipes, NO_COLOR, and a non-UTF-8 locale stay plain ASCII.
balerx_banner() {
  label=$1
  if [ -z "${label:-}" ]; then
    echo "balerx_banner: version is required" >&2
    return 1
  fi
  case "$label" in
    v*) ;;
    *) label="v${label}" ;;
  esac
  cols=${COLUMNS:-}
  if [ -z "$cols" ]; then
    cols=$(tput cols 2>/dev/null || true)
  fi
  case "$cols" in
    ''|*[!0-9]*) cols=80 ;;
  esac
  plain=0
  if [ ! -t 1 ] || [ -n "${NO_COLOR+x}" ]; then
    plain=1
  fi
  unicode=0
  if [ "$plain" = 0 ]; then
    charmap=$(locale charmap 2>/dev/null || printf '%s' UTF-8)
    case "$charmap" in
      UTF-8|utf8|utf-8|UTF8) unicode=1 ;;
    esac
  fi
  if [ "$plain" = 1 ] || [ "$unicode" = 0 ]; then
    if [ "$cols" -lt 70 ]; then
      printf '%s\n' ">< Balerx Gate  ${label}"
    else
      printf '%s\n' 'Balerx Gate' 'Security for AI agents' "$label"
    fi
    return 0
  fi
  truecolor=0
  case "${COLORTERM:-}" in
    truecolor|24bit) truecolor=1 ;;
  esac
  if [ "$cols" -lt 70 ]; then
    if [ "$truecolor" = 1 ]; then
  printf '\033[38;2;176;18;46m▟█▙\033[0m Balerx Gate  \033[38;2;176;18;46m%s\033[0m\n' "$label"
    else
  printf '\033[38;5;124m▟█▙\033[0m Balerx Gate  \033[38;5;124m%s\033[0m\n' "$label"
    fi
    return 0
  fi
  if [ "$truecolor" = 1 ]; then
  printf ' \033[38;2;176;18;46m        ▄██▄      \033[0m  \033[38;2;142;16;36m█\033[38;2;144;16;36m█\033[38;2;146;16;37m█\033[38;2;148;16;38m▄\033[0m \033[38;2;153;16;39m▄\033[38;2;155;16;40m█\033[38;2;157;16;40m█\033[38;2;160;17;41m▄\033[0m \033[38;2;164;17;42m█\033[0m    \033[38;2;176;18;46m█\033[38;2;178;21;49m█\033[38;2;180;25;52m█\033[38;2;183;28;56m█\033[0m \033[38;2;187;35;62m█\033[38;2;190;39;66m▀\033[38;2;192;43;69m▀\033[38;2;195;46;72m▄\033[0m \033[38;2;199;53;79m█\033[0m  \033[38;2;207;64;89m█\033[0m  \n'
  printf ' \033[38;2;176;18;46m      ▄██████▄    \033[0m  \033[38;2;142;16;36m█\033[0m  \033[38;2;148;16;38m█\033[0m \033[38;2;153;16;39m█\033[0m  \033[38;2;160;17;41m█\033[0m \033[38;2;164;17;42m█\033[0m    \033[38;2;176;18;46m█\033[0m    \033[38;2;187;35;62m█\033[0m  \033[38;2;195;46;72m█\033[0m \033[38;2;199;53;79m▀\033[38;2;202;57;82m▄\033[38;2;204;61;86m▄\033[38;2;207;64;89m▀\033[0m  \n'
  printf ' \033[38;2;176;18;46m    ▄██████████▄  \033[0m  \033[38;2;142;16;36m█\033[38;2;144;16;36m█\033[38;2;146;16;37m█\033[38;2;148;16;38m▄\033[0m \033[38;2;153;16;39m█\033[38;2;155;16;40m█\033[38;2;157;16;40m█\033[38;2;160;17;41m█\033[0m \033[38;2;164;17;42m█\033[0m    \033[38;2;176;18;46m█\033[38;2;178;21;49m█\033[38;2;180;25;52m█\033[0m  \033[38;2;187;35;62m█\033[38;2;190;39;66m▀\033[38;2;192;43;69m▀\033[38;2;195;46;72m▄\033[0m  \033[38;2;202;57;82m█\033[38;2;204;61;86m█\033[0m   \n'
  printf ' \033[38;2;176;18;46m  ▄███▀▀  ▀▀████▄ \033[0m  \033[38;2;142;16;36m█\033[0m  \033[38;2;148;16;38m█\033[0m \033[38;2;153;16;39m█\033[0m  \033[38;2;160;17;41m█\033[0m \033[38;2;164;17;42m█\033[0m    \033[38;2;176;18;46m█\033[0m    \033[38;2;187;35;62m█\033[0m \033[38;2;192;43;69m▀\033[38;2;195;46;72m▄\033[0m \033[38;2;199;53;79m▄\033[38;2;202;57;82m▀\033[38;2;204;61;86m▀\033[38;2;207;64;89m▄\033[0m  \n'
  printf ' \033[38;2;176;18;46m █████      ▀████ \033[0m  \033[38;2;142;16;36m█\033[38;2;144;16;36m█\033[38;2;146;16;37m█\033[38;2;148;16;38m▀\033[0m \033[38;2;153;16;39m█\033[0m  \033[38;2;160;17;41m█\033[0m \033[38;2;164;17;42m█\033[38;2;166;17;43m█\033[38;2;169;17;44m█\033[38;2;171;17;44m▀\033[0m \033[38;2;176;18;46m█\033[38;2;178;21;49m█\033[38;2;180;25;52m█\033[38;2;183;28;56m█\033[0m \033[38;2;187;35;62m█\033[0m  \033[38;2;195;46;72m█\033[0m \033[38;2;199;53;79m█\033[0m  \033[38;2;207;64;89m█\033[0m  \n'
  printf ' \033[38;2;176;18;46m ████        ▀███ \033[0m  \033[38;2;142;16;36m▄\033[38;2;144;16;36m█\033[38;2;146;16;37m█\033[38;2;148;16;38m█\033[0m \033[38;2;153;16;39m▄\033[38;2;155;16;40m█\033[38;2;157;16;40m█\033[38;2;160;17;41m▄\033[0m \033[38;2;164;17;42m█\033[38;2;166;17;43m█\033[38;2;169;17;44m█\033[38;2;171;17;44m█\033[0m \033[38;2;176;18;46m█\033[38;2;178;21;49m█\033[38;2;180;25;52m█\033[38;2;183;28;56m█\033[0m            \n'
  printf ' \033[38;2;176;18;46m ███▀       ▄████ \033[0m  \033[38;2;142;16;36m█\033[0m    \033[38;2;153;16;39m█\033[0m  \033[38;2;160;17;41m█\033[0m  \033[38;2;166;17;43m█\033[38;2;169;17;44m█\033[0m  \033[38;2;176;18;46m█\033[0m               \n'
  printf ' \033[38;2;176;18;46m ███          ▀██ \033[0m  \033[38;2;142;16;36m█\033[0m \033[38;2;146;16;37m▀\033[38;2;148;16;38m█\033[0m \033[38;2;153;16;39m█\033[38;2;155;16;40m█\033[38;2;157;16;40m█\033[38;2;160;17;41m█\033[0m  \033[38;2;166;17;43m█\033[38;2;169;17;44m█\033[0m  \033[38;2;176;18;46m█\033[38;2;178;21;49m█\033[38;2;180;25;52m█\033[0m             \n'
  printf ' \033[38;2;176;18;46m ███     ▄█▄   ██ \033[0m  \033[38;2;142;16;36m█\033[0m  \033[38;2;148;16;38m█\033[0m \033[38;2;153;16;39m█\033[0m  \033[38;2;160;17;41m█\033[0m  \033[38;2;166;17;43m█\033[38;2;169;17;44m█\033[0m  \033[38;2;176;18;46m█\033[0m               \n'
  printf ' \033[38;2;176;18;46m ███     ▀███▄▄██ \033[0m  \033[38;2;142;16;36m▀\033[38;2;144;16;36m█\033[38;2;146;16;37m█\033[38;2;148;16;38m▀\033[0m \033[38;2;153;16;39m█\033[0m  \033[38;2;160;17;41m█\033[0m  \033[38;2;166;17;43m█\033[38;2;169;17;44m█\033[0m  \033[38;2;176;18;46m█\033[38;2;178;21;49m█\033[38;2;180;25;52m█\033[38;2;183;28;56m█\033[0m            \n'
  printf ' \033[38;2;176;18;46m ███       ██████ \033[0m                                 \n'
  printf ' \033[38;2;176;18;46m████        ██████\033[0m  \033[38;2;168;132;138mSecurity\033[0m \033[38;2;168;132;138mfor\033[0m \033[38;2;168;132;138mAI\033[0m \033[38;2;168;132;138magents\033[0m   \033[38;2;176;18;46m%s\033[0m\n' "$label"
  else
  printf ' \033[38;5;124m        ▄██▄      \033[0m  \033[38;5;88m█\033[38;5;88m█\033[38;5;88m█\033[38;5;88m▄\033[0m \033[38;5;88m▄\033[38;5;124m█\033[38;5;124m█\033[38;5;124m▄\033[0m \033[38;5;124m█\033[0m    \033[38;5;124m█\033[38;5;125m█\033[38;5;125m█\033[38;5;125m█\033[0m \033[38;5;125m█\033[38;5;125m▀\033[38;5;125m▀\033[38;5;161m▄\033[0m \033[38;5;167m█\033[0m  \033[38;5;167m█\033[0m  \n'
  printf ' \033[38;5;124m      ▄██████▄    \033[0m  \033[38;5;88m█\033[0m  \033[38;5;88m█\033[0m \033[38;5;88m█\033[0m  \033[38;5;124m█\033[0m \033[38;5;124m█\033[0m    \033[38;5;124m█\033[0m    \033[38;5;125m█\033[0m  \033[38;5;161m█\033[0m \033[38;5;167m▀\033[38;5;167m▄\033[38;5;167m▄\033[38;5;167m▀\033[0m  \n'
  printf ' \033[38;5;124m    ▄██████████▄  \033[0m  \033[38;5;88m█\033[38;5;88m█\033[38;5;88m█\033[38;5;88m▄\033[0m \033[38;5;88m█\033[38;5;124m█\033[38;5;124m█\033[38;5;124m█\033[0m \033[38;5;124m█\033[0m    \033[38;5;124m█\033[38;5;125m█\033[38;5;125m█\033[0m  \033[38;5;125m█\033[38;5;125m▀\033[38;5;125m▀\033[38;5;161m▄\033[0m  \033[38;5;167m█\033[38;5;167m█\033[0m   \n'
  printf ' \033[38;5;124m  ▄███▀▀  ▀▀████▄ \033[0m  \033[38;5;88m█\033[0m  \033[38;5;88m█\033[0m \033[38;5;88m█\033[0m  \033[38;5;124m█\033[0m \033[38;5;124m█\033[0m    \033[38;5;124m█\033[0m    \033[38;5;125m█\033[0m \033[38;5;125m▀\033[38;5;161m▄\033[0m \033[38;5;167m▄\033[38;5;167m▀\033[38;5;167m▀\033[38;5;167m▄\033[0m  \n'
  printf ' \033[38;5;124m █████      ▀████ \033[0m  \033[38;5;88m█\033[38;5;88m█\033[38;5;88m█\033[38;5;88m▀\033[0m \033[38;5;88m█\033[0m  \033[38;5;124m█\033[0m \033[38;5;124m█\033[38;5;124m█\033[38;5;124m█\033[38;5;124m▀\033[0m \033[38;5;124m█\033[38;5;125m█\033[38;5;125m█\033[38;5;125m█\033[0m \033[38;5;125m█\033[0m  \033[38;5;161m█\033[0m \033[38;5;167m█\033[0m  \033[38;5;167m█\033[0m  \n'
  printf ' \033[38;5;124m ████        ▀███ \033[0m  \033[38;5;88m▄\033[38;5;88m█\033[38;5;88m█\033[38;5;88m█\033[0m \033[38;5;88m▄\033[38;5;124m█\033[38;5;124m█\033[38;5;124m▄\033[0m \033[38;5;124m█\033[38;5;124m█\033[38;5;124m█\033[38;5;124m█\033[0m \033[38;5;124m█\033[38;5;125m█\033[38;5;125m█\033[38;5;125m█\033[0m            \n'
  printf ' \033[38;5;124m ███▀       ▄████ \033[0m  \033[38;5;88m█\033[0m    \033[38;5;88m█\033[0m  \033[38;5;124m█\033[0m  \033[38;5;124m█\033[38;5;124m█\033[0m  \033[38;5;124m█\033[0m               \n'
  printf ' \033[38;5;124m ███          ▀██ \033[0m  \033[38;5;88m█\033[0m \033[38;5;88m▀\033[38;5;88m█\033[0m \033[38;5;88m█\033[38;5;124m█\033[38;5;124m█\033[38;5;124m█\033[0m  \033[38;5;124m█\033[38;5;124m█\033[0m  \033[38;5;124m█\033[38;5;125m█\033[38;5;125m█\033[0m             \n'
  printf ' \033[38;5;124m ███     ▄█▄   ██ \033[0m  \033[38;5;88m█\033[0m  \033[38;5;88m█\033[0m \033[38;5;88m█\033[0m  \033[38;5;124m█\033[0m  \033[38;5;124m█\033[38;5;124m█\033[0m  \033[38;5;124m█\033[0m               \n'
  printf ' \033[38;5;124m ███     ▀███▄▄██ \033[0m  \033[38;5;88m▀\033[38;5;88m█\033[38;5;88m█\033[38;5;88m▀\033[0m \033[38;5;88m█\033[0m  \033[38;5;124m█\033[0m  \033[38;5;124m█\033[38;5;124m█\033[0m  \033[38;5;124m█\033[38;5;125m█\033[38;5;125m█\033[38;5;125m█\033[0m            \n'
  printf ' \033[38;5;124m ███       ██████ \033[0m                                 \n'
  printf ' \033[38;5;124m████        ██████\033[0m  \033[38;5;138mSecurity\033[0m \033[38;5;138mfor\033[0m \033[38;5;138mAI\033[0m \033[38;5;138magents\033[0m   \033[38;5;124m%s\033[0m\n' "$label"
  fi
}

if [ "${BALERX_INSTALL_LIB:-}" = "1" ]; then
  return 0 2>/dev/null || exit 0
fi

balerx_warn_ignored_overrides
target=$(balerx_target)
asset=$(balerx_asset "$target")
balerx_linux_preflight || exit 1
if [ -n "${BALERX_VERSION:-}" ]; then
  if ! balerx_version_ok "$BALERX_VERSION"; then
    echo "BALERX_VERSION must be a release version like 1.2.3 or v1.2.3." >&2
    exit 1
  fi
fi
install_dir=$(balerx_install_dest) || exit 1
if ! mkdir -p "$install_dir"; then
  echo "Could not create the install directory: ${install_dir}" >&2
  exit 1
fi
if [ -n "${BALERX_VERSION:-}" ]; then
  base=$(balerx_release_base) || exit 1
  version=${BALERX_VERSION#v}
  tag="v${version}"
else
  tag=$(balerx_latest_tag) || exit 1
  base=$(printf 'https://github.com/%s/releases/download/%s' "$BALERX_PUBLIC_REPO" "$tag")
fi
workdir=$(mktemp -d)
trap 'rm -rf "$workdir"' EXIT
cd "$workdir"

echo "Downloading ${asset}"
balerx_download "${base}/SHA256SUMS" SHA256SUMS "$tag"
balerx_download "${base}/${asset}" "$asset" "$tag"

expected=$(awk -v name="$asset" '$2 == name { print $1; exit }' SHA256SUMS)
if command -v sha256sum >/dev/null 2>&1; then
  actual=$(sha256sum "$asset" | awk '{ print $1 }')
else
  actual=$(shasum -a 256 "$asset" | awk '{ print $1 }')
fi
if [ -z "$expected" ]; then
  echo "No checksum for ${asset} was found in SHA256SUMS." >&2
  exit 1
fi
if [ "$expected" != "$actual" ]; then
  echo "Checksum verification failed for ${asset}." >&2
  exit 1
fi
balerx_verify_signature "$base" "$asset" "$tag"
stage=$(mktemp -d "${workdir}/extract.XXXXXX")
balerx_extract_archive "$asset" "$stage"

case "$asset" in
  *.zip) binary=balerx.exe ;;
  *) binary=balerx ;;
esac
if ! balerx_regular_inside "${stage}/${binary}" "$stage"; then
  echo "The archive did not contain a regular ${binary} file." >&2
  exit 1
fi

installed_name=$(balerx_install_name)
chmod 755 "${stage}/${binary}"
mv "${stage}/${binary}" "${install_dir}/${installed_name}"
installed_path="${install_dir}/${installed_name}"
version_status=0
version_out=$("$installed_path" --version 2>&1) || version_status=$?
if [ "$version_status" -ne 0 ]; then
  rm -f "$installed_path"
  echo "Installed ${installed_path}, but it failed to run --version." >&2
  printf '%s\n' "$version_out" >&2
  exit 1
fi
want=${tag#v}
flat=$(printf '%s' "$version_out" | tr "$(printf '\r\n')" '  ')
case " ${flat} " in
  *" ${want} "* | *" v${want} "*) ;;
  *)
    rm -f "$installed_path"
    echo "Installed ${installed_path}, but --version did not report ${tag}." >&2
    printf '%s\n' "$version_out" >&2
    exit 1
    ;;
esac
balerx_banner "$tag"
echo ""
echo "Installed ${installed_path}"
case ":${PATH}:" in
  *":${install_dir}:"*)
    echo "balerx is ready to use in this window. New terminals will pick it up automatically."
    ;;
  *)
    echo "This window does not have ${install_dir} on PATH yet. Run:"
    echo "  export PATH=\"${install_dir}:\$PATH\""
    echo "New terminals pick it up after that directory is in your shell profile."
    ;;
esac
echo ""
echo "Next steps:"
echo "  balerx setup"
echo "  balerx scan"
echo "  balerx scan --json scan.json --sarif scan.sarif --html report.html"
echo '  export BALERX_API_KEY="<key>"'
echo "  balerx upload --api-url https://balerxgate.com --scan scan.json"
echo "Create an ingest key in Settings or Onboarding. It is shown once. See https://balerxgate.com/docs/upload"
