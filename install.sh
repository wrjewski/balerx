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
  if [ -n "${BALERX_REPO:-}${BALERX_GITHUB_REPO:-}${BALERX_RELEASE_BASE_URL:-}" ]; then
    echo "WARNING: BALERX_REPO, BALERX_GITHUB_REPO, and BALERX_RELEASE_BASE_URL are ignored. Downloads come only from https://github.com/wrjewski/balerx/." >&2
  fi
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
  effective=$(curl --fail --location --silent --show-error --output /dev/null --write-out '%{url_effective}' "https://github.com/${BALERX_PUBLIC_REPO}/releases/latest") || return 1
  tag=${effective##*/}
  if ! balerx_version_ok "$tag"; then
    echo "The latest release tag is not a version: ${tag}" >&2
    return 1
  fi
  printf '%s\n' "$tag"
}

# Check SHA256SUMS with keyless cosign, or the archive with gh, when one is installed.
# A missing verifier prints a warning. A failed verification stops the install.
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
    GH_PROMPT_DISABLED=1 gh attestation verify "$archive" \
      --repo "$BALERX_PUBLIC_REPO" \
      --signer-workflow "${BALERX_PUBLIC_REPO}/.github/workflows/release.yml" \
      --source-ref "refs/tags/${tag}" \
      --cert-identity "$cert_identity"
    return $?
  fi
  echo "WARNING: SHA256SUMS matched, but the release signature was not checked. Install cosign, or install gh with 'gh attestation verify', to verify wrjewski/balerx releases." >&2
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

# Banner matches balerx-cli banner.rs for v0.2.1. Pipes, NO_COLOR, and a non-UTF-8 locale stay plain ASCII.
balerx_banner() {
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
      printf '%s\n' '>< Balerx Gate  v0.2.1'
    else
      printf '%s\n' 'Balerx Gate' 'Security for AI agents' 'v0.2.1'
    fi
    return 0
  fi
  truecolor=0
  case "${COLORTERM:-}" in
    truecolor|24bit) truecolor=1 ;;
  esac
  if [ "$cols" -lt 70 ]; then
    if [ "$truecolor" = 1 ]; then
  printf '\033[38;2;176;18;46m▟█▙\033[0m Balerx Gate  \033[38;2;176;18;46mv0.2.1\033[0m\n'
    else
  printf '\033[38;5;124m▟█▙\033[0m Balerx Gate  \033[38;5;124mv0.2.1\033[0m\n'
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
  printf ' \033[38;2;176;18;46m████        ██████\033[0m  \033[38;2;168;132;138mSecurity\033[0m \033[38;2;168;132;138mfor\033[0m \033[38;2;168;132;138mAI\033[0m \033[38;2;168;132;138magents\033[0m   \033[38;2;176;18;46mv0.2.1\033[0m\n'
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
  printf ' \033[38;5;124m████        ██████\033[0m  \033[38;5;138mSecurity\033[0m \033[38;5;138mfor\033[0m \033[38;5;138mAI\033[0m \033[38;5;138magents\033[0m   \033[38;5;124mv0.2.1\033[0m\n'
  fi
}

if [ "${BALERX_INSTALL_LIB:-}" = "1" ]; then
  return 0 2>/dev/null || exit 0
fi

balerx_warn_ignored_overrides
target=$(balerx_target)
asset=$(balerx_asset "$target")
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
if ! curl --fail --location --silent --show-error "${base}/SHA256SUMS" --output SHA256SUMS; then
  echo "No Balerx Gate release checksum was found." >&2
  echo "Install from source instead:" >&2
  echo "  cargo install --git https://github.com/${BALERX_PUBLIC_REPO}.git --path balerx-sensor/crates/balerx-cli" >&2
  exit 1
fi
curl --fail --location --silent --show-error "${base}/${asset}" --output "$asset"

expected=$(awk -v name="$asset" '$2 == name { print $1; exit }' SHA256SUMS)
if command -v sha256sum >/dev/null 2>&1; then
  actual=$(sha256sum "$asset" | awk '{ print $1 }')
else
  actual=$(shasum -a 256 "$asset" | awk '{ print $1 }')
fi
if [ -z "$expected" ] || [ "$expected" != "$actual" ]; then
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

dest=${HOME}/.local/bin
mkdir -p "$dest"
chmod 755 "${stage}/${binary}"
mv "${stage}/${binary}" "${dest}/balerx"
balerx_banner
echo ""
echo "Installed ${dest}/balerx"
case ":${PATH}:" in
  *":${dest}:"*)
    echo "balerx is ready to use in this window. New terminals will pick it up automatically."
    ;;
  *)
    echo "This window does not have ${dest} on PATH yet. Run:"
    echo "  export PATH=\"${dest}:\$PATH\""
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
