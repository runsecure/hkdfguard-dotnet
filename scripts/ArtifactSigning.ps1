<#
.SYNOPSIS
    Shared Authenticode signing helpers for Azure Artifact Signing. Dot-source
    this file; it defines functions and does nothing on its own:

        . (Join-Path $PSScriptRoot "ArtifactSigning.ps1")

.DESCRIPTION
    Signs with the Windows SDK signtool.exe plus the Artifact Signing
    signtool plugin ("dlib"), which sends each file's digest to the Artifact
    Signing account named in a metadata JSON file and receives the signature
    back. The private key never leaves Microsoft's HSMs, so there is no
    certificate file or thumbprint involved.

    Ported from runsecure/hkdfguard-native-windows's
    scripts/ArtifactSigning.ps1, so both repositories sign the same way with
    the same certificate profile. Two checks are added here: the plugin must
    be validly signed by Microsoft before signtool loads it, and a signed
    file passes verification only if the HkdfGuard publisher signed it.

    What the signing machine needs (see README.md, "Signing and releases"):
      - Windows SDK signtool.exe 10.0.22621 or newer (x64). The 20348 SDK's
        signtool is not supported by the plugin.
      - The Artifact Signing client tools (winget install -e --id
        Microsoft.Azure.ArtifactSigningClientTools), which install the x64
        plugin under %LOCALAPPDATA%\Microsoft\MicrosoftArtifactSigningClientTools.
      - .NET 8 or newer (the plugin rolls forward to newer major versions).
      - A metadata JSON file naming the account endpoint, account and
        certificate profile - build\signing\metadata.json by default.
      - An Azure sign-in the plugin can use - by default `az login` - for an
        identity holding the "Artifact Signing Certificate Profile Signer"
        role on the account or profile.

    Artifact Signing certificates are valid for three days, so every
    signature is RFC 3161 timestamped; an untimestamped signature would stop
    validating after that. Assert-ArtifactSignature checks for it.

    Overrides, in order of precedence: the function parameters, then the
    environment variables HKDFGUARD_SIGNING_METADATA, HKDFGUARD_SIGNING_DLIB
    and HKDFGUARD_SIGNTOOL, then the defaults above.
#>

$script:ArtifactSigningTimestampUrl = "http://timestamp.acs.microsoft.com"

# Who a signed file must be signed by: the same publisher, root and Artifact
# Signing profile WindowsNativeLibraryLoader requires of the native
# HkdfGuard.dll (ExpectedPublisher, ExpectedRootSha256, ExpectedProfileEku).
# Only the root is pinned: Artifact Signing reissues the leaf every few days
# and rotates its intermediates. These follow the certificate profile named in
# build\signing\metadata.json; signing under another profile means changing
# them too.
$script:ArtifactSigningPublisher = "CN=Torin Blair, O=Torin Blair, L=Littleton, S=co, C=US"
$script:ArtifactSigningRootSha256 = "5367F20C7ADE0E2BCA790915056D086B720C33C1FA2A2661ACF787E3292E1270"
$script:ArtifactSigningProfileEku = "1.3.6.1.4.1.311.97.492781510.305179978.413069662.611988563"
$script:ArtifactSigningCodeSigningEku = "1.3.6.1.5.5.7.3.3"

# Fails unless a file carries a valid Authenticode signature from Microsoft.
# signtool runs with the Azure sign-in and the plugin loaded into it, so
# whichever copy is used, chosen or found, must be Microsoft's.
function Assert-MicrosoftSigned {
    param([Parameter(Mandatory)][string]$Path, [Parameter(Mandatory)][string]$What, [Parameter(Mandatory)][string]$Remedy)
    $signature = Get-AuthenticodeSignature -LiteralPath $Path
    if ($signature.Status -ne "Valid" -or $signature.SignerCertificate.Subject -notmatch '(^|, )O=Microsoft Corporation(,|$)') {
        throw "$What at $Path is not validly signed by Microsoft ($($signature.Status): $($signature.SignerCertificate.Subject)). $Remedy"
    }
}

# Newest x64 signtool.exe from Windows SDK 10.0.22621 or later, or the one
# named by -Path or HKDFGUARD_SIGNTOOL. Either way it must be signed by
# Microsoft.
function Get-ArtifactSigningSignTool {
    param([string]$Path)
    if (-not $Path) { $Path = $env:HKDFGUARD_SIGNTOOL }
    if ($Path) {
        if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) { throw "signtool.exe not found at $Path" }
        $resolved = (Resolve-Path -LiteralPath $Path).Path
        Assert-MicrosoftSigned -Path $resolved -What "signtool" -Remedy "Point HKDFGUARD_SIGNTOOL at the Windows SDK's signtool.exe, or unset it."
        return $resolved
    }
    $candidates = Get-ChildItem "${env:ProgramFiles(x86)}\Windows Kits\10\bin\*\x64\signtool.exe" -ErrorAction SilentlyContinue |
        Where-Object {
            $version = $null
            [version]::TryParse($_.Directory.Parent.Name, [ref]$version) -and
                $version -ge [version]"10.0.22621.0" -and $version.Build -ne 20348
        } |
        Sort-Object { [version]$_.Directory.Parent.Name } -Descending
    if (-not $candidates) {
        throw "No x64 signtool.exe from Windows SDK 10.0.22621 or newer was found under Windows Kits\10\bin. Install the Windows SDK signing tools."
    }
    $found = $candidates[0].FullName
    Assert-MicrosoftSigned -Path $found -What "signtool" -Remedy "Reinstall the Windows SDK signing tools."
    return $found
}

# The x64 Artifact Signing plugin (Azure.CodeSigning.Dlib.dll). Must match
# signtool's architecture, which is x64 here.
function Get-ArtifactSigningDlib {
    param([string]$Path)
    if (-not $Path) { $Path = $env:HKDFGUARD_SIGNING_DLIB }
    if (-not $Path) { $Path = Join-Path $env:LOCALAPPDATA "Microsoft\MicrosoftArtifactSigningClientTools\Azure.CodeSigning.Dlib.dll" }
    if (-not (Test-Path $Path)) {
        throw "Artifact Signing plugin not found at $Path. Install the client tools: winget install -e --id Microsoft.Azure.ArtifactSigningClientTools"
    }
    # signtool loads this file into its own process, holding the Azure sign-in,
    # and the default location is writable by the user: it must be Microsoft's.
    Assert-MicrosoftSigned -Path (Resolve-Path $Path).Path -What "The Artifact Signing plugin" -Remedy "Reinstall the client tools."
    $bytes = [IO.File]::ReadAllBytes((Resolve-Path $Path).Path)
    $peOffset = [BitConverter]::ToInt32($bytes, 0x3C)
    $machine = [BitConverter]::ToUInt16($bytes, $peOffset + 4)
    if ($machine -ne 0x8664) {
        throw ("{0} is not the x64 plugin (machine type 0x{1:X4}); the x64 signtool needs the x64 plugin." -f $Path, $machine)
    }
    return (Resolve-Path $Path).Path
}

# Loads and checks the metadata JSON. Returns its full path and parsed form.
function Get-ArtifactSigningMetadata {
    param([string]$Path)
    if (-not $Path) { $Path = $env:HKDFGUARD_SIGNING_METADATA }
    if (-not $Path) { $Path = Join-Path (Split-Path -Parent $PSScriptRoot) "build\signing\metadata.json" }
    if (-not (Test-Path $Path)) {
        throw "Signing metadata not found at $Path. Create it from build\signing\metadata.json's format, or pass -SigningMetadata."
    }
    $fullPath = (Resolve-Path $Path).Path
    try {
        $metadata = Get-Content -Raw $fullPath | ConvertFrom-Json
    } catch {
        throw "Signing metadata $fullPath is not valid JSON: $($_.Exception.Message)"
    }
    foreach ($field in "Endpoint", "CodeSigningAccountName", "CertificateProfileName") {
        if ([string]::IsNullOrWhiteSpace($metadata.$field) -or $metadata.$field -match '^<.*>$') {
            throw "Signing metadata $fullPath has no real value for '$field'."
        }
    }
    if ($metadata.Endpoint -notmatch '^https://[a-z0-9]+\.codesigning\.azure\.net/?$') {
        throw "Signing metadata Endpoint '$($metadata.Endpoint)' is not an Artifact Signing regional endpoint (https://<region>.codesigning.azure.net). It must match the account's region."
    }
    return [PSCustomObject]@{ Path = $fullPath; Data = $metadata }
}

# When the plugin is allowed to use the Azure CLI sign-in (the default),
# makes sure `az` is reachable from this process - a terminal opened before
# the CLI was installed doesn't see it on PATH, and neither would the plugin
# signtool loads - and that it is signed in.
function Assert-ArtifactSigningAuth {
    param([Parameter(Mandatory)] $Metadata)
    $excluded = @($Metadata.Data.ExcludeCredentials)
    if ($excluded -contains "AzureCliCredential") {
        Write-Host "Azure CLI credential excluded by the metadata; relying on the remaining sign-in methods."
        return
    }
    if (-not (Get-Command az -ErrorAction SilentlyContinue)) {
        $cliBin = Join-Path $env:ProgramFiles "Microsoft SDKs\Azure\CLI2\wbin"
        if (Test-Path (Join-Path $cliBin "az.cmd")) {
            $env:PATH = "$cliBin;$env:PATH"
        } else {
            throw "The Azure CLI (az) is not installed or not on PATH, and the signing metadata relies on its sign-in. Install it, or sign in another way and exclude AzureCliCredential."
        }
    }
    # Native stderr under ErrorActionPreference=Stop throws in Windows
    # PowerShell 5.1, so the check runs with Continue and reads the exit code.
    $saved = $ErrorActionPreference
    $ErrorActionPreference = "Continue"
    try {
        $account = & az account show --query "user.name" -o tsv 2>$null
        $exit = $LASTEXITCODE
    } finally {
        $ErrorActionPreference = $saved
    }
    if ($exit -ne 0 -or -not $account) {
        throw "The Azure CLI is not signed in. Run 'az login' with an account that holds the Artifact Signing Certificate Profile Signer role, then retry."
    }
    Write-Host "Signing as Azure CLI account: $account"
}

# Checks everything signing needs before any build work starts. Returns the
# resolved configuration for Invoke-ArtifactSigning.
function Initialize-ArtifactSigning {
    param([string]$MetadataPath, [string]$DlibPath, [string]$SignToolPath)
    $config = [PSCustomObject]@{
        SignTool = Get-ArtifactSigningSignTool -Path $SignToolPath
        Dlib     = Get-ArtifactSigningDlib -Path $DlibPath
        Metadata = Get-ArtifactSigningMetadata -Path $MetadataPath
    }
    Write-Host "signtool:  $($config.SignTool)"
    Write-Host "plugin:    $($config.Dlib)"
    Write-Host "metadata:  $($config.Metadata.Path)"
    Write-Host ("account:   {0} / profile {1} at {2}" -f $config.Metadata.Data.CodeSigningAccountName,
        $config.Metadata.Data.CertificateProfileName, $config.Metadata.Data.Endpoint)
    Assert-ArtifactSigningAuth -Metadata $config.Metadata
    return $config
}

# True when a file carries a valid, timestamped Authenticode signature.
function Test-ArtifactSignature {
    param([Parameter(Mandatory)][string]$File)
    $signature = Get-AuthenticodeSignature -FilePath $File
    return ($signature.Status -eq "Valid" -and $null -ne $signature.TimeStamperCertificate)
}

# Fails unless a signing certificate is the HkdfGuard publisher's: the
# expected subject, issued for code signing under the expected Artifact
# Signing profile, chaining to the expected root. Get-AuthenticodeSignature
# has already checked the chain is trusted, but any trusted root could issue
# that subject, so the chain is rebuilt offline from the certificates embedded
# in the file to see which root it ends at. Expiry is ignored: the leaf lives
# only days, and the signature's timestamp is what keeps it valid.
function Assert-ArtifactSigningPublisher {
    param([Parameter(Mandatory)][string]$File, [Parameter(Mandatory)] $Signature)
    $leaf = $Signature.SignerCertificate
    if ($leaf.Subject -cne $script:ArtifactSigningPublisher) {
        throw "$File is signed by '$($leaf.Subject)', not the HkdfGuard publisher '$script:ArtifactSigningPublisher'."
    }
    $ekus = @($leaf.EnhancedKeyUsageList | ForEach-Object { $_.ObjectId })
    if ($ekus -cnotcontains $script:ArtifactSigningCodeSigningEku -or $ekus -cnotcontains $script:ArtifactSigningProfileEku) {
        throw "$File is not signed for code signing under HkdfGuard's Artifact Signing profile (EKUs: $($ekus -join ', '))."
    }
    $embedded = New-Object Security.Cryptography.X509Certificates.X509Certificate2Collection
    $embedded.Import($File)
    $chain = New-Object Security.Cryptography.X509Certificates.X509Chain
    try {
        $policy = $chain.ChainPolicy
        $policy.RevocationMode = "NoCheck"
        $policy.VerificationFlags = "IgnoreNotTimeValid"
        $policy.ExtraStore.AddRange($embedded)
        if ($policy.PSObject.Properties["DisableCertificateDownloads"]) {
            $policy.DisableCertificateDownloads = $true # not in Windows PowerShell's .NET Framework
        }
        if (-not $chain.Build($leaf)) {
            throw "$File has no complete, trusted certificate chain ($(($chain.ChainStatus | ForEach-Object { $_.Status }) -join ', '))."
        }
        $root = $chain.ChainElements[$chain.ChainElements.Count - 1].Certificate
        $sha256 = [Security.Cryptography.SHA256]::Create()
        try {
            $rootSha256 = [BitConverter]::ToString($sha256.ComputeHash($root.RawData)) -replace '-', ''
        } finally {
            $sha256.Dispose()
        }
        if ($rootSha256 -ne $script:ArtifactSigningRootSha256) {
            throw "$File chains to '$($root.Subject)' (SHA-256 $rootSha256), not the Artifact Signing root HkdfGuard is signed under."
        }
    } finally {
        $chain.Dispose()
    }
}

# Fails unless every file has a valid, timestamped signature from the
# HkdfGuard publisher, and reports who signed each one.
function Assert-ArtifactSignature {
    param([Parameter(Mandatory)][string[]]$Files, [Parameter(Mandatory)] $Config)
    & $Config.SignTool verify /pa /tw $Files | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "signtool verify /pa failed (exit $LASTEXITCODE)" }
    foreach ($file in $Files) {
        $signature = Get-AuthenticodeSignature -FilePath $file
        if ($signature.Status -ne "Valid") {
            throw "$file signature status is $($signature.Status): $($signature.StatusMessage)"
        }
        if ($null -eq $signature.TimeStamperCertificate) {
            throw "$file is signed but not timestamped; it would stop validating when the 3-day certificate expires."
        }
        Assert-ArtifactSigningPublisher -File $file -Signature $signature
        Write-Host ("[OK]   {0}: signed by {1}, timestamped" -f (Split-Path -Leaf $file),
            $signature.SignerCertificate.GetNameInfo([Security.Cryptography.X509Certificates.X509NameType]::SimpleName, $false)) -ForegroundColor Green
    }
}

# Signs files (any mix of .dll, .exe, .msi) through Artifact Signing, then
# verifies them.
function Invoke-ArtifactSigning {
    param([Parameter(Mandatory)][string[]]$Files, [Parameter(Mandatory)] $Config)
    foreach ($file in $Files) {
        if (-not (Test-Path $file)) { throw "file to sign not found: $file" }
    }
    Write-Host "Signing $($Files.Count) file(s)..."
    & $Config.SignTool sign /v /fd SHA256 /tr $script:ArtifactSigningTimestampUrl /td SHA256 `
        /dlib $Config.Dlib /dmdf $Config.Metadata.Path $Files
    if ($LASTEXITCODE -ne 0) {
        throw "signtool sign failed (exit $LASTEXITCODE). A 403 usually means the metadata Endpoint doesn't match the account's region, or the signing identity lacks the Certificate Profile Signer role. Re-run signtool with /debug for details."
    }
    Assert-ArtifactSignature -Files $Files -Config $Config
}
