# Install the balerx CLI for the current user. No administrator rights.
# UTF-8 without a BOM, and ASCII, so Windows PowerShell 5.1 does not misread it.
# Tests set BALERX_INSTALL_LIB=1 and call Get-BalerxTarget.
$ErrorActionPreference = 'Stop'

function Get-BalerxTarget {
  $os = if ($env:BALERX_INSTALL_OS) { $env:BALERX_INSTALL_OS } else { 'windows' }
  $arch = if ($env:BALERX_INSTALL_ARCH) { $env:BALERX_INSTALL_ARCH } else { $env:PROCESSOR_ARCHITECTURE }
  switch -Regex ($arch) {
    '^(AMD64|x64|x86_64)$' { $archName = 'x86_64' }
    '^(ARM64|aarch64|arm64)$' { $archName = 'aarch64' }
    default { throw "Unsupported architecture: $arch" }
  }
  if ($os -notmatch '^(windows|Windows|Win32NT)$') {
    throw "install.ps1 supports Windows. On macOS or Linux, use install.sh."
  }
  return "$archName-pc-windows-msvc"
}

function Test-BalerxPathEntry([string]$PathValue, [string]$Directory) {
  if ([string]::IsNullOrWhiteSpace($PathValue) -or [string]::IsNullOrWhiteSpace($Directory)) {
    return $false
  }
  $wanted = $Directory.Trim().TrimEnd('\')
  foreach ($part in ($PathValue -split ';')) {
    $entry = $part.Trim().TrimEnd('\')
    if ($entry -and ($entry -ieq $wanted)) {
      return $true
    }
  }
  return $false
}

function Add-BalerxPathEntry([string]$PathValue, [string]$Directory) {
  if ([string]::IsNullOrWhiteSpace($PathValue)) {
    return $Directory
  }
  return ($PathValue.TrimEnd(';') + ';' + $Directory)
}

# Public installs always come from this repository. BALERX_REPO and
# BALERX_RELEASE_BASE_URL are ignored so a caller cannot retarget the download.
$script:BalerxPublicRepo = 'wrjewski/balerx'

function Test-BalerxVersion([string]$Version) {
  return $Version -cmatch '\Av?[0-9]+\.[0-9]+\.[0-9]+\z'
}

function Get-BalerxCosignIdentity([string]$Tag) {
  if (-not (Test-BalerxVersion $Tag)) {
    throw "Tag is not a release version."
  }
  $escaped = $Tag.Replace('.', '\.')
  return ('^https://github.com/{0}/\.github/workflows/release\.yml@refs/tags/{1}$' -f $script:BalerxPublicRepo, $escaped)
}

function Test-BalerxArchiveEntry([string]$Entry) {
  if ([string]::IsNullOrWhiteSpace($Entry)) { return $false }
  $normalized = $Entry.Replace('\', '/')
  if ($normalized.StartsWith('/') -or $normalized.Contains('//')) { return $false }
  if ($normalized -match '^[A-Za-z]:') { return $false }
  foreach ($part in ($normalized -split '/')) {
    if ($part -eq '..') { return $false }
  }
  return $true
}

function Write-BalerxIgnoredOverrides {
  if (-not ($env:BALERX_REPO -or $env:BALERX_GITHUB_REPO -or $env:BALERX_RELEASE_BASE_URL)) {
    return
  }
  Write-Warning 'A download override is set, but this installer ignores it.'
  if ($env:BALERX_RELEASE_BASE_URL) {
    Write-Warning 'BALERX_RELEASE_BASE_URL is set. It cannot retarget downloads.'
  }
  Write-Warning 'BALERX_REPO, BALERX_GITHUB_REPO, and BALERX_RELEASE_BASE_URL are ignored. Downloads come only from https://github.com/wrjewski/balerx/releases/.'
}

function Get-BalerxReleaseBase([string]$Repo) {
  if ($env:BALERX_VERSION) {
    if (-not (Test-BalerxVersion $env:BALERX_VERSION)) {
      Write-Error 'BALERX_VERSION must be a release version like 1.2.3 or v1.2.3.'
      exit 1
    }
    $version = $env:BALERX_VERSION
    if ($version.StartsWith('v')) { $version = $version.Substring(1) }
    return "https://github.com/$($script:BalerxPublicRepo)/releases/download/v$version"
  }
  return "https://github.com/$($script:BalerxPublicRepo)/releases/latest/download"
}

function Confirm-BalerxSignature([string]$Base, [string]$Work, [string]$Archive, [string]$Tag) {
  $identity = Get-BalerxCosignIdentity $Tag
  $certIdentity = "https://github.com/$($script:BalerxPublicRepo)/.github/workflows/release.yml@refs/tags/$Tag"
  $cosign = Get-Command cosign -ErrorAction SilentlyContinue
  if ($cosign) {
    $bundle = Join-Path $Work 'SHA256SUMS.bundle'
    try {
      Invoke-WebRequest -Uri "$Base/SHA256SUMS.bundle" -OutFile $bundle -UseBasicParsing
    } catch {
      Write-Error "cosign is installed, but SHA256SUMS.bundle was not downloaded."
      exit 1
    }
    $sums = Join-Path $Work 'SHA256SUMS'
    & cosign verify-blob --bundle $bundle --certificate-oidc-issuer "https://token.actions.githubusercontent.com" --certificate-identity-regexp $identity $sums
    if ($LASTEXITCODE -ne 0) {
      Write-Error "Signature verification failed for SHA256SUMS."
      exit 1
    }
    return
  }
  $gh = Get-Command gh -ErrorAction SilentlyContinue
  if ($gh) {
    & gh attestation verify --help *> $null
    if ($LASTEXITCODE -eq 0) {
      $env:GH_PROMPT_DISABLED = '1'
      & gh attestation verify $Archive --repo $script:BalerxPublicRepo --signer-workflow "$($script:BalerxPublicRepo)/.github/workflows/release.yml" --source-ref "refs/tags/$Tag" --cert-identity $certIdentity
      $ghStatus = $LASTEXITCODE
      Write-Host "cosign is not installed."
      Write-BalerxCosignHint $Base $identity
      if ($ghStatus -ne 0) {
        Write-Error 'GitHub artifact attestation verification failed.'
        exit 1
      }
      return
    }
  }
  Write-Warning "SHA256SUMS matched, but the release signature was not checked. Install cosign, or install gh with 'gh attestation verify', to verify wrjewski/balerx releases."
  Write-Host "cosign is not installed."
  Write-BalerxCosignHint $Base $identity
}

function Write-BalerxCosignHint([string]$Base, [string]$Identity) {
  Write-Host "Verify the release signature with cosign:"
  Write-Host "  Download $Base/SHA256SUMS.bundle"
  Write-Host "  cosign verify-blob --bundle SHA256SUMS.bundle --certificate-oidc-issuer https://token.actions.githubusercontent.com --certificate-identity-regexp '$Identity' SHA256SUMS"
}

function Get-BalerxHttpStatus($ErrorRecord) {
  $responses = @()
  if ($ErrorRecord.Exception -and $ErrorRecord.Exception.Response) {
    $responses += $ErrorRecord.Exception.Response
  }
  if ($ErrorRecord.Exception.InnerException -and $ErrorRecord.Exception.InnerException.Response) {
    $responses += $ErrorRecord.Exception.InnerException.Response
  }
  foreach ($response in $responses) {
    if ($null -ne $response -and $null -ne $response.StatusCode) {
      return [int]$response.StatusCode
    }
  }
  return 0
}

function Save-BalerxReleaseFile([string]$Url, [string]$Destination, [string]$Tag) {
  try {
    Invoke-WebRequest -Uri $Url -OutFile $Destination -UseBasicParsing
  } catch {
    $status = Get-BalerxHttpStatus $_
    if (Test-Path -LiteralPath $Destination) {
      Remove-Item -LiteralPath $Destination -Force -ErrorAction SilentlyContinue
    }
    if ($status -eq 404) {
      Write-Error "No Balerx Gate release was found for $Tag (HTTP 404). The tag may be missing, or the file is not attached to that release: $Url"
      exit 1
    }
    if ($status -eq 0) {
      Write-Error "Download failed for $Url. Check the network connection and try again."
      exit 1
    }
    Write-Error "Download failed for $Url (HTTP $status)."
    exit 1
  }
}

function Test-BalerxZipSpecial([System.IO.Compression.ZipArchiveEntry]$Entry) {
  $attrs = [uint32]$Entry.ExternalAttributes
  $mode = ($attrs -shr 16) -band 0xF000
  # 0xA000 symlink, plus fifo, device, and socket modes. Hard links are not a zip type.
  return ($mode -eq 0xA000 -or $mode -eq 0x1000 -or $mode -eq 0x2000 -or $mode -eq 0x6000 -or $mode -eq 0xC000)
}

function Resolve-BalerxLatestTag {
  $url = "https://github.com/$($script:BalerxPublicRepo)/releases/latest"
  try {
    $resp = Invoke-WebRequest -Uri $url -MaximumRedirection 5 -UseBasicParsing
  } catch {
    $status = Get-BalerxHttpStatus $_
    if ($status -eq 404) {
      Write-Error "No Balerx Gate release was found (HTTP 404). The latest tag may be missing: $url"
      exit 1
    }
    if ($status -eq 0) {
      Write-Error "Download failed for $url. Check the network connection and try again."
      exit 1
    }
    Write-Error "Download failed for $url (HTTP $status)."
    exit 1
  }
  $tag = ($resp.BaseResponse.ResponseUri.AbsolutePath -split '/')[-1]
  if (-not (Test-BalerxVersion $tag)) {
    Write-Error "The latest release tag is not a version: $tag"
    exit 1
  }
  return $tag
}

# Block glyphs are ASCII tokens so Windows PowerShell 5.1 can read this file without a BOM.
# ~e U+2580, ~c U+2584, ~b U+2588, ~q U+2599, ~p U+259F.
function Expand-BalerxBannerLine([string]$Line) {
  return $Line.Replace('~e', [string][char]0x2580).Replace('~c', [string][char]0x2584).Replace('~b', [string][char]0x2588).Replace('~q', [string][char]0x2599).Replace('~p', [string][char]0x259F)
}

# Banner art matches balerx-cli banner.rs. The printed version is the release tag
# being installed. ~v is that tag. Pipes, NO_COLOR, and a code page other than UTF-8 or OEM US stay plain ASCII.
function Write-BalerxBanner([string]$Version) {
  if ([string]::IsNullOrWhiteSpace($Version)) {
    throw 'Write-BalerxBanner: version is required'
  }
  if (-not $Version.StartsWith('v')) { $Version = 'v' + $Version }
  $cols = 80
  if ($env:COLUMNS -match '^\d+$') {
    $parsed = [int]$env:COLUMNS
    if ($parsed -gt 0) { $cols = $parsed }
  } elseif ($Host.UI -and $Host.UI.RawUI) {
    try {
      $width = $Host.UI.RawUI.WindowSize.Width
      if ($width -gt 0) { $cols = $width }
    } catch {}
  }
  $plain = $false
  if ($null -ne $env:NO_COLOR) { $plain = $true }
  try {
    if ([Console]::IsOutputRedirected) { $plain = $true }
  } catch {
    $plain = $true
  }
  $unicode = $false
  if (-not $plain) {
    $cp = 0
    try { $cp = [Console]::OutputEncoding.CodePage } catch {}
    if ($cp -eq 65001 -or $cp -eq 437) { $unicode = $true }
  }
  if ($plain -or -not $unicode) {
    if ($cols -lt 70) {
      Write-Host ('>< Balerx Gate  ' + $Version)
    } else {
      Write-Host 'Balerx Gate'
      Write-Host 'Security for AI agents'
      Write-Host $Version
    }
    return
  }
  $truecolor = $env:COLORTERM -eq 'truecolor' -or $env:COLORTERM -eq '24bit'
  $esc = [string][char]27
  $narrowTrue = @(
    '\033[38;2;176;18;46m~p~b~q\033[0m Balerx Gate  \033[38;2;176;18;46m~v\033[0m'
  )
  $narrowAnsi = @(
    '\033[38;5;124m~p~b~q\033[0m Balerx Gate  \033[38;5;124m~v\033[0m'
  )
  $wideTrue = @(
    ' \033[38;2;176;18;46m        ~c~b~b~c      \033[0m  \033[38;2;142;16;36m~b\033[38;2;144;16;36m~b\033[38;2;146;16;37m~b\033[38;2;148;16;38m~c\033[0m \033[38;2;153;16;39m~c\033[38;2;155;16;40m~b\033[38;2;157;16;40m~b\033[38;2;160;17;41m~c\033[0m \033[38;2;164;17;42m~b\033[0m    \033[38;2;176;18;46m~b\033[38;2;178;21;49m~b\033[38;2;180;25;52m~b\033[38;2;183;28;56m~b\033[0m \033[38;2;187;35;62m~b\033[38;2;190;39;66m~e\033[38;2;192;43;69m~e\033[38;2;195;46;72m~c\033[0m \033[38;2;199;53;79m~b\033[0m  \033[38;2;207;64;89m~b\033[0m  '
    ' \033[38;2;176;18;46m      ~c~b~b~b~b~b~b~c    \033[0m  \033[38;2;142;16;36m~b\033[0m  \033[38;2;148;16;38m~b\033[0m \033[38;2;153;16;39m~b\033[0m  \033[38;2;160;17;41m~b\033[0m \033[38;2;164;17;42m~b\033[0m    \033[38;2;176;18;46m~b\033[0m    \033[38;2;187;35;62m~b\033[0m  \033[38;2;195;46;72m~b\033[0m \033[38;2;199;53;79m~e\033[38;2;202;57;82m~c\033[38;2;204;61;86m~c\033[38;2;207;64;89m~e\033[0m  '
    ' \033[38;2;176;18;46m    ~c~b~b~b~b~b~b~b~b~b~b~c  \033[0m  \033[38;2;142;16;36m~b\033[38;2;144;16;36m~b\033[38;2;146;16;37m~b\033[38;2;148;16;38m~c\033[0m \033[38;2;153;16;39m~b\033[38;2;155;16;40m~b\033[38;2;157;16;40m~b\033[38;2;160;17;41m~b\033[0m \033[38;2;164;17;42m~b\033[0m    \033[38;2;176;18;46m~b\033[38;2;178;21;49m~b\033[38;2;180;25;52m~b\033[0m  \033[38;2;187;35;62m~b\033[38;2;190;39;66m~e\033[38;2;192;43;69m~e\033[38;2;195;46;72m~c\033[0m  \033[38;2;202;57;82m~b\033[38;2;204;61;86m~b\033[0m   '
    ' \033[38;2;176;18;46m  ~c~b~b~b~e~e  ~e~e~b~b~b~b~c \033[0m  \033[38;2;142;16;36m~b\033[0m  \033[38;2;148;16;38m~b\033[0m \033[38;2;153;16;39m~b\033[0m  \033[38;2;160;17;41m~b\033[0m \033[38;2;164;17;42m~b\033[0m    \033[38;2;176;18;46m~b\033[0m    \033[38;2;187;35;62m~b\033[0m \033[38;2;192;43;69m~e\033[38;2;195;46;72m~c\033[0m \033[38;2;199;53;79m~c\033[38;2;202;57;82m~e\033[38;2;204;61;86m~e\033[38;2;207;64;89m~c\033[0m  '
    ' \033[38;2;176;18;46m ~b~b~b~b~b      ~e~b~b~b~b \033[0m  \033[38;2;142;16;36m~b\033[38;2;144;16;36m~b\033[38;2;146;16;37m~b\033[38;2;148;16;38m~e\033[0m \033[38;2;153;16;39m~b\033[0m  \033[38;2;160;17;41m~b\033[0m \033[38;2;164;17;42m~b\033[38;2;166;17;43m~b\033[38;2;169;17;44m~b\033[38;2;171;17;44m~e\033[0m \033[38;2;176;18;46m~b\033[38;2;178;21;49m~b\033[38;2;180;25;52m~b\033[38;2;183;28;56m~b\033[0m \033[38;2;187;35;62m~b\033[0m  \033[38;2;195;46;72m~b\033[0m \033[38;2;199;53;79m~b\033[0m  \033[38;2;207;64;89m~b\033[0m  '
    ' \033[38;2;176;18;46m ~b~b~b~b        ~e~b~b~b \033[0m  \033[38;2;142;16;36m~c\033[38;2;144;16;36m~b\033[38;2;146;16;37m~b\033[38;2;148;16;38m~b\033[0m \033[38;2;153;16;39m~c\033[38;2;155;16;40m~b\033[38;2;157;16;40m~b\033[38;2;160;17;41m~c\033[0m \033[38;2;164;17;42m~b\033[38;2;166;17;43m~b\033[38;2;169;17;44m~b\033[38;2;171;17;44m~b\033[0m \033[38;2;176;18;46m~b\033[38;2;178;21;49m~b\033[38;2;180;25;52m~b\033[38;2;183;28;56m~b\033[0m            '
    ' \033[38;2;176;18;46m ~b~b~b~e       ~c~b~b~b~b \033[0m  \033[38;2;142;16;36m~b\033[0m    \033[38;2;153;16;39m~b\033[0m  \033[38;2;160;17;41m~b\033[0m  \033[38;2;166;17;43m~b\033[38;2;169;17;44m~b\033[0m  \033[38;2;176;18;46m~b\033[0m               '
    ' \033[38;2;176;18;46m ~b~b~b          ~e~b~b \033[0m  \033[38;2;142;16;36m~b\033[0m \033[38;2;146;16;37m~e\033[38;2;148;16;38m~b\033[0m \033[38;2;153;16;39m~b\033[38;2;155;16;40m~b\033[38;2;157;16;40m~b\033[38;2;160;17;41m~b\033[0m  \033[38;2;166;17;43m~b\033[38;2;169;17;44m~b\033[0m  \033[38;2;176;18;46m~b\033[38;2;178;21;49m~b\033[38;2;180;25;52m~b\033[0m             '
    ' \033[38;2;176;18;46m ~b~b~b     ~c~b~c   ~b~b \033[0m  \033[38;2;142;16;36m~b\033[0m  \033[38;2;148;16;38m~b\033[0m \033[38;2;153;16;39m~b\033[0m  \033[38;2;160;17;41m~b\033[0m  \033[38;2;166;17;43m~b\033[38;2;169;17;44m~b\033[0m  \033[38;2;176;18;46m~b\033[0m               '
    ' \033[38;2;176;18;46m ~b~b~b     ~e~b~b~b~c~c~b~b \033[0m  \033[38;2;142;16;36m~e\033[38;2;144;16;36m~b\033[38;2;146;16;37m~b\033[38;2;148;16;38m~e\033[0m \033[38;2;153;16;39m~b\033[0m  \033[38;2;160;17;41m~b\033[0m  \033[38;2;166;17;43m~b\033[38;2;169;17;44m~b\033[0m  \033[38;2;176;18;46m~b\033[38;2;178;21;49m~b\033[38;2;180;25;52m~b\033[38;2;183;28;56m~b\033[0m            '
    ' \033[38;2;176;18;46m ~b~b~b       ~b~b~b~b~b~b \033[0m                                 '
    ' \033[38;2;176;18;46m~b~b~b~b        ~b~b~b~b~b~b\033[0m  \033[38;2;168;132;138mSecurity\033[0m \033[38;2;168;132;138mfor\033[0m \033[38;2;168;132;138mAI\033[0m \033[38;2;168;132;138magents\033[0m   \033[38;2;176;18;46m~v\033[0m'
  )
  $wideAnsi = @(
    ' \033[38;5;124m        ~c~b~b~c      \033[0m  \033[38;5;88m~b\033[38;5;88m~b\033[38;5;88m~b\033[38;5;88m~c\033[0m \033[38;5;88m~c\033[38;5;124m~b\033[38;5;124m~b\033[38;5;124m~c\033[0m \033[38;5;124m~b\033[0m    \033[38;5;124m~b\033[38;5;125m~b\033[38;5;125m~b\033[38;5;125m~b\033[0m \033[38;5;125m~b\033[38;5;125m~e\033[38;5;125m~e\033[38;5;161m~c\033[0m \033[38;5;167m~b\033[0m  \033[38;5;167m~b\033[0m  '
    ' \033[38;5;124m      ~c~b~b~b~b~b~b~c    \033[0m  \033[38;5;88m~b\033[0m  \033[38;5;88m~b\033[0m \033[38;5;88m~b\033[0m  \033[38;5;124m~b\033[0m \033[38;5;124m~b\033[0m    \033[38;5;124m~b\033[0m    \033[38;5;125m~b\033[0m  \033[38;5;161m~b\033[0m \033[38;5;167m~e\033[38;5;167m~c\033[38;5;167m~c\033[38;5;167m~e\033[0m  '
    ' \033[38;5;124m    ~c~b~b~b~b~b~b~b~b~b~b~c  \033[0m  \033[38;5;88m~b\033[38;5;88m~b\033[38;5;88m~b\033[38;5;88m~c\033[0m \033[38;5;88m~b\033[38;5;124m~b\033[38;5;124m~b\033[38;5;124m~b\033[0m \033[38;5;124m~b\033[0m    \033[38;5;124m~b\033[38;5;125m~b\033[38;5;125m~b\033[0m  \033[38;5;125m~b\033[38;5;125m~e\033[38;5;125m~e\033[38;5;161m~c\033[0m  \033[38;5;167m~b\033[38;5;167m~b\033[0m   '
    ' \033[38;5;124m  ~c~b~b~b~e~e  ~e~e~b~b~b~b~c \033[0m  \033[38;5;88m~b\033[0m  \033[38;5;88m~b\033[0m \033[38;5;88m~b\033[0m  \033[38;5;124m~b\033[0m \033[38;5;124m~b\033[0m    \033[38;5;124m~b\033[0m    \033[38;5;125m~b\033[0m \033[38;5;125m~e\033[38;5;161m~c\033[0m \033[38;5;167m~c\033[38;5;167m~e\033[38;5;167m~e\033[38;5;167m~c\033[0m  '
    ' \033[38;5;124m ~b~b~b~b~b      ~e~b~b~b~b \033[0m  \033[38;5;88m~b\033[38;5;88m~b\033[38;5;88m~b\033[38;5;88m~e\033[0m \033[38;5;88m~b\033[0m  \033[38;5;124m~b\033[0m \033[38;5;124m~b\033[38;5;124m~b\033[38;5;124m~b\033[38;5;124m~e\033[0m \033[38;5;124m~b\033[38;5;125m~b\033[38;5;125m~b\033[38;5;125m~b\033[0m \033[38;5;125m~b\033[0m  \033[38;5;161m~b\033[0m \033[38;5;167m~b\033[0m  \033[38;5;167m~b\033[0m  '
    ' \033[38;5;124m ~b~b~b~b        ~e~b~b~b \033[0m  \033[38;5;88m~c\033[38;5;88m~b\033[38;5;88m~b\033[38;5;88m~b\033[0m \033[38;5;88m~c\033[38;5;124m~b\033[38;5;124m~b\033[38;5;124m~c\033[0m \033[38;5;124m~b\033[38;5;124m~b\033[38;5;124m~b\033[38;5;124m~b\033[0m \033[38;5;124m~b\033[38;5;125m~b\033[38;5;125m~b\033[38;5;125m~b\033[0m            '
    ' \033[38;5;124m ~b~b~b~e       ~c~b~b~b~b \033[0m  \033[38;5;88m~b\033[0m    \033[38;5;88m~b\033[0m  \033[38;5;124m~b\033[0m  \033[38;5;124m~b\033[38;5;124m~b\033[0m  \033[38;5;124m~b\033[0m               '
    ' \033[38;5;124m ~b~b~b          ~e~b~b \033[0m  \033[38;5;88m~b\033[0m \033[38;5;88m~e\033[38;5;88m~b\033[0m \033[38;5;88m~b\033[38;5;124m~b\033[38;5;124m~b\033[38;5;124m~b\033[0m  \033[38;5;124m~b\033[38;5;124m~b\033[0m  \033[38;5;124m~b\033[38;5;125m~b\033[38;5;125m~b\033[0m             '
    ' \033[38;5;124m ~b~b~b     ~c~b~c   ~b~b \033[0m  \033[38;5;88m~b\033[0m  \033[38;5;88m~b\033[0m \033[38;5;88m~b\033[0m  \033[38;5;124m~b\033[0m  \033[38;5;124m~b\033[38;5;124m~b\033[0m  \033[38;5;124m~b\033[0m               '
    ' \033[38;5;124m ~b~b~b     ~e~b~b~b~c~c~b~b \033[0m  \033[38;5;88m~e\033[38;5;88m~b\033[38;5;88m~b\033[38;5;88m~e\033[0m \033[38;5;88m~b\033[0m  \033[38;5;124m~b\033[0m  \033[38;5;124m~b\033[38;5;124m~b\033[0m  \033[38;5;124m~b\033[38;5;125m~b\033[38;5;125m~b\033[38;5;125m~b\033[0m            '
    ' \033[38;5;124m ~b~b~b       ~b~b~b~b~b~b \033[0m                                 '
    ' \033[38;5;124m~b~b~b~b        ~b~b~b~b~b~b\033[0m  \033[38;5;138mSecurity\033[0m \033[38;5;138mfor\033[0m \033[38;5;138mAI\033[0m \033[38;5;138magents\033[0m   \033[38;5;124m~v\033[0m'
  )
  if ($cols -lt 70 -and $truecolor) { $chosen = $narrowTrue }
  elseif ($cols -lt 70) { $chosen = $narrowAnsi }
  elseif ($truecolor) { $chosen = $wideTrue }
  else { $chosen = $wideAnsi }
  foreach ($line in $chosen) {
    Write-Host ((Expand-BalerxBannerLine $line).Replace('~v', $Version).Replace('\033', $esc))
  }
}

if ($env:BALERX_INSTALL_LIB -eq '1') {
  return
}

Write-BalerxIgnoredOverrides
if ([string]::IsNullOrWhiteSpace($env:LOCALAPPDATA)) {
  Write-Error 'LOCALAPPDATA is not set. Set LOCALAPPDATA before installing so balerx can be placed in the per-user local app data directory.'
  exit 1
}
$dest = Join-Path $env:LOCALAPPDATA 'balerx'
New-Item -ItemType Directory -Force -Path $dest | Out-Null
$target = Get-BalerxTarget
$asset = "balerx-$target.zip"
if ($env:BALERX_VERSION) {
  if (-not (Test-BalerxVersion $env:BALERX_VERSION)) {
    Write-Error 'BALERX_VERSION must be a release version like 1.2.3 or v1.2.3.'
    exit 1
  }
  $base = Get-BalerxReleaseBase
  $tag = $env:BALERX_VERSION
  if (-not $tag.StartsWith('v')) { $tag = "v$tag" }
} else {
  $tag = Resolve-BalerxLatestTag
  $base = "https://github.com/$($script:BalerxPublicRepo)/releases/download/$tag"
}
$work = Join-Path ([System.IO.Path]::GetTempPath()) ("balerx-install-" + [guid]::NewGuid().ToString('n'))
New-Item -ItemType Directory -Path $work | Out-Null

try {
  $sumsPath = Join-Path $work 'SHA256SUMS'
  $assetPath = Join-Path $work $asset
  Write-Host "Downloading $asset"
  Save-BalerxReleaseFile "$base/SHA256SUMS" $sumsPath $tag
  Save-BalerxReleaseFile "$base/$asset" $assetPath $tag
  $expected = $null
  foreach ($line in Get-Content -Path $sumsPath) {
    $parts = $line -split '\s+'
    if ($parts.Length -ge 2 -and $parts[1] -eq $asset) {
      $expected = $parts[0].ToLowerInvariant()
      break
    }
  }
  $actual = (Get-FileHash -Algorithm SHA256 -Path $assetPath).Hash.ToLowerInvariant()
  if (-not $expected) {
    Write-Error "No checksum for $asset was found in SHA256SUMS."
    exit 1
  }
  if ($expected -ne $actual) {
    Write-Error "Checksum verification failed for $asset."
    exit 1
  }
  Confirm-BalerxSignature $base $work $assetPath $tag
  Add-Type -AssemblyName System.IO.Compression.FileSystem
  $zip = [System.IO.Compression.ZipFile]::OpenRead($assetPath)
  try {
    foreach ($entry in $zip.Entries) {
      if (-not (Test-BalerxArchiveEntry $entry.FullName)) {
        Write-Error "Archive entry is not confined to the install directory: $($entry.FullName)"
        exit 1
      }
      if (Test-BalerxZipSpecial $entry) {
        Write-Error "Archive entry is a link or special file: $($entry.FullName)"
        exit 1
      }
    }
  } finally {
    $zip.Dispose()
  }
  $stage = Join-Path $work 'extract'
  New-Item -ItemType Directory -Path $stage | Out-Null
  Expand-Archive -Path $assetPath -DestinationPath $stage -Force
  $exe = Join-Path $stage 'balerx.exe'
  $exeItem = Get-Item -LiteralPath $exe -Force
  if (($exeItem.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) {
    Write-Error 'The archive did not contain a regular balerx.exe file.'
    exit 1
  }
  $stageFull = [System.IO.Path]::GetFullPath($stage)
  $exeFull = [System.IO.Path]::GetFullPath($exe)
  if (-not $exeFull.StartsWith($stageFull, [System.StringComparison]::OrdinalIgnoreCase)) {
    Write-Error 'The archive did not contain a regular balerx.exe file.'
    exit 1
  }
  $installed = Join-Path $dest 'balerx.exe'
  Copy-Item -Force -Path $exe -Destination $installed
  try {
    $versionOut = (& $installed --version 2>&1 | Out-String).Trim()
    $versionCode = $LASTEXITCODE
  } catch {
    Remove-Item -LiteralPath $installed -Force -ErrorAction SilentlyContinue
    Write-Error "Installed $installed, but it failed to run --version."
    exit 1
  }
  if ($versionCode -ne 0) {
    Remove-Item -LiteralPath $installed -Force -ErrorAction SilentlyContinue
    Write-Error "Installed $installed, but it failed to run --version."
    exit 1
  }
  $bare = $tag
  if ($bare.StartsWith('v')) { $bare = $bare.Substring(1) }
  $versionPattern = '(^|\s)v?' + [regex]::Escape($bare) + '(\s|$)'
  if ($versionOut -notmatch $versionPattern) {
    Remove-Item -LiteralPath $installed -Force -ErrorAction SilentlyContinue
    Write-Error "Installed $installed, but --version did not report $tag."
    exit 1
  }
  $userPath = [Environment]::GetEnvironmentVariable('Path', 'User')
  if (-not (Test-BalerxPathEntry $userPath $dest)) {
    [Environment]::SetEnvironmentVariable('Path', (Add-BalerxPathEntry $userPath $dest), 'User')
  }
  # $env:Path is the process environment, including when this file is run with iex.
  if (-not (Test-BalerxPathEntry $env:Path $dest)) {
    $env:Path = Add-BalerxPathEntry $env:Path $dest
  }
  Write-BalerxBanner $tag
  Write-Host ""
  Write-Host "Installed $installed"
  Write-Host "balerx is ready to use in this window. New terminals will pick it up automatically."
  Write-Host ""
  Write-Host "Next steps:"
  Write-Host "  balerx setup"
  Write-Host "  balerx scan"
  Write-Host "  balerx scan --json scan.json --sarif scan.sarif --html report.html"
  Write-Host "  `$env:BALERX_API_KEY = `"<key>`""
  Write-Host "  balerx upload --api-url https://balerxgate.com --scan scan.json"
  Write-Host "Create an ingest key in Settings or Onboarding. It is shown once. See https://balerxgate.com/docs/upload"
} finally {
  Remove-Item -Recurse -Force $work -ErrorAction SilentlyContinue
}
