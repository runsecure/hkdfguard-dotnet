<#
.SYNOPSIS
    What release.yml checks and records around the packages: the version, the
    release manifest, what nuget.org holds, and the release record. Dot-source
    this file after HkdfGuardPackaging.ps1; it defines functions and does
    nothing on its own.

.DESCRIPTION
    release-manifest.json is written by the verify job, attested with the
    packages, and attached to the GitHub Release. It names the version, the
    commit, the run that built the packages, and each package's SHA-256.

    release-record.json is written last, from what the jobs reported: the tag,
    the branch, the approvals and what happened to each package on nuget.org.

    Works in Windows PowerShell 5.1 and PowerShell 7.
#>

$script:HkdfGuardManifestName = "release-manifest.json"

# Fails unless Version is the one the repository is prepared for: <Version> in
# Directory.Build.props, with a heading of its own in docs/release-notes.md.
# So the release pull request, not whoever starts the run, decides the version.
function Assert-HkdfGuardReleaseVersion {
    param(
        [Parameter(Mandatory)][string]$RepoRoot,
        [Parameter(Mandatory)][string]$Version
    )
    ConvertFrom-HkdfGuardTag -Tag "v$Version" | Out-Null
    $prepared = Get-HkdfGuardPreparedVersion -RepoRoot $RepoRoot
    if ($prepared -cne $Version) {
        throw "Directory.Build.props is at $prepared, not $Version. Change it in a pull request to main first."
    }
    $notes = Get-Content -LiteralPath (Join-Path (Join-Path $RepoRoot "docs") "release-notes.md")
    if (-not ($notes | Where-Object { $_ -cmatch "^## $([Regex]::Escape($Version))(\s|$)" })) {
        throw "docs/release-notes.md has no '## $Version' heading. Add the release's notes in a pull request to main first."
    }
}

function Get-HkdfGuardPreparedVersion {
    param([Parameter(Mandatory)][string]$RepoRoot)
    $props = New-Object Xml.XmlDocument
    $props.Load((Join-Path (Resolve-Path -LiteralPath $RepoRoot).Path "Directory.Build.props"))
    $versions = @($props.SelectNodes("/Project/PropertyGroup/Version"))
    if ($versions.Count -ne 1) { throw "Directory.Build.props must have exactly one <Version>; it has $($versions.Count)." }
    return $versions[0].InnerText.Trim()
}

function Write-HkdfGuardJson {
    param([Parameter(Mandatory)] $Value, [Parameter(Mandatory)][string]$Path)
    $full = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($Path)
    [IO.File]::WriteAllText($full, (($Value | ConvertTo-Json -Depth 8) + "`n"), (New-Object Text.UTF8Encoding $false))
}

# Writes the manifest for every package and symbols package in Assets.
function New-HkdfGuardReleaseManifest {
    param(
        [Parameter(Mandatory)][string]$Assets,
        [Parameter(Mandatory)][string]$Version,
        [Parameter(Mandatory)][string]$Repository,
        [Parameter(Mandatory)][string]$Commit,
        [Parameter(Mandatory)][string]$RunId
    )
    $files = @(Get-ChildItem -LiteralPath $Assets -File | Where-Object { $_.Name -match '\.s?nupkg$' } | Sort-Object Name)
    if ($files.Count -eq 0) { throw "No packages in $Assets." }
    $manifest = [ordered]@{
        schema_version = 1
        version        = "v$Version"
        source         = [ordered]@{ repository = $Repository; commit = $Commit; branch = "main" }
        build_run      = $RunId
        artifacts      = @($files | ForEach-Object {
            [ordered]@{ name = $_.Name; sha256 = (Get-FileHash -LiteralPath $_.FullName -Algorithm SHA256).Hash.ToLowerInvariant() }
        })
    }
    Write-HkdfGuardJson -Value $manifest -Path (Join-Path $Assets $script:HkdfGuardManifestName)
}

# Fails unless the manifest in Assets is well formed, is for this version,
# repository, commit and run, and names exactly the packages there with the
# SHA-256 each has - every one in PackageIds, each with its symbols - and the
# folder holds nothing else but each package's .sha256 file, which must agree.
function Assert-HkdfGuardReleaseManifest {
    param(
        [Parameter(Mandatory)][string]$Assets,
        [Parameter(Mandatory)][string]$Version,
        [Parameter(Mandatory)][string]$Repository,
        [Parameter(Mandatory)][string]$Commit,
        [Parameter(Mandatory)][string]$RunId,
        [Parameter(Mandatory)][string[]]$PackageIds
    )
    $path = Join-Path $Assets $script:HkdfGuardManifestName
    if (-not (Test-Path -LiteralPath $path)) { throw "There is no $($script:HkdfGuardManifestName)." }
    try { $manifest = Get-Content -LiteralPath $path -Raw | ConvertFrom-Json }
    catch { throw "The release manifest is not valid JSON: $($_.Exception.Message)" }
    $expected = [ordered]@{
        "schema_version"    = @($manifest.schema_version, "1")
        "version"           = @($manifest.version, "v$Version")
        "source.repository" = @($manifest.source.repository, $Repository)
        "source.commit"     = @($manifest.source.commit, $Commit)
        "source.branch"     = @($manifest.source.branch, "main")
        "build_run"         = @($manifest.build_run, $RunId)
    }
    foreach ($field in $expected.Keys) {
        if ([string]$expected[$field][0] -cne $expected[$field][1]) {
            throw "The release manifest's $field is '$($expected[$field][0])', not '$($expected[$field][1])'."
        }
    }

    $wanted = @($PackageIds | ForEach-Object { "$_.$Version.nupkg"; "$_.$Version.snupkg" })
    $listed = @{}
    foreach ($artifact in @($manifest.artifacts)) {
        $name = [string]$artifact.name
        if ($wanted -cnotcontains $name) { throw "The release manifest names '$name', which isn't one of this release's packages." }
        if ($listed.ContainsKey($name)) { throw "The release manifest names $name twice." }
        if ([string]$artifact.sha256 -cnotmatch '^[0-9a-f]{64}$') { throw "The release manifest has no valid SHA-256 for $name." }
        $listed[$name] = [string]$artifact.sha256
    }
    $present = @(Get-ChildItem -LiteralPath $Assets -File -Force | Select-Object -ExpandProperty Name)
    foreach ($name in $wanted) {
        if (-not $listed.ContainsKey($name)) { throw "The release manifest doesn't name $name." }
        if ($present -cnotcontains $name) { throw "$name is missing." }
        $actual = (Get-FileHash -LiteralPath (Join-Path $Assets $name) -Algorithm SHA256).Hash.ToLowerInvariant()
        if ($actual -cne $listed[$name]) { throw "$name has SHA-256 $actual, but the release manifest names $($listed[$name])." }
        if ($present -cnotcontains "$name.sha256") { throw "$name.sha256 is missing." }
        if ((Get-Content -LiteralPath (Join-Path $Assets "$name.sha256") -Raw).Trim() -cne $actual) { throw "$name.sha256 doesn't match $name." }
    }
    $allowed = $wanted + @($wanted | ForEach-Object { "$_.sha256" }) + $script:HkdfGuardManifestName
    $extra = @($present | Where-Object { $allowed -cnotcontains $_ })
    if ($extra.Count -gt 0) { throw "Unexpected files beside the packages: $($extra -join ', ')" }
    Write-Host "The release manifest matches all $($wanted.Count) packages and symbols packages."
}

# nuget.org's versions of a package, as its package-download API lists them;
# none for a package it doesn't have. Any other failure throws.
function Get-HkdfGuardPublishedVersions {
    param([Parameter(Mandatory)][string]$Id)
    try {
        $index = Invoke-RestMethod -UseBasicParsing -TimeoutSec 60 -Uri "https://api.nuget.org/v3-flatcontainer/$($Id.ToLowerInvariant())/index.json"
        return @($index.versions)
    } catch {
        if ($_.Exception.Response -and [int]$_.Exception.Response.StatusCode -eq 404) { return @() }
        throw
    }
}

# Fails if nuget.org has any of the packages at this version already.
function Assert-HkdfGuardVersionUnpublished {
    param([Parameter(Mandatory)][string[]]$PackageIds, [Parameter(Mandatory)][string]$Version)
    $published = @($PackageIds | Where-Object { @(Get-HkdfGuardPublishedVersions -Id $_) -contains $Version })
    if ($published.Count -gt 0) {
        throw "nuget.org already has $Version of $($published -join ', '). A version is never published twice: use a new one, or, if a release run failed part way, re-run that run's failed jobs."
    }
    Write-Host "nuget.org has none of the $($PackageIds.Count) packages at $Version."
}

# The entries by which two packages differ, ignoring .signature.p7s, which
# nuget.org adds to every package it serves; none if they are the same. A
# name used twice, ignoring case, throws: readers may take either entry.
function Compare-HkdfGuardPackageEntries {
    param([Parameter(Mandatory)][string]$Path, [Parameter(Mandatory)][string]$OtherPath)
    Add-Type -AssemblyName System.IO.Compression, System.IO.Compression.FileSystem
    $sets = foreach ($file in $Path, $OtherPath) {
        $zip = [IO.Compression.ZipFile]::OpenRead((Resolve-Path -LiteralPath $file).Path)
        $sha = [Security.Cryptography.SHA256]::Create()
        try {
            $hashes = @{}
            foreach ($entry in $zip.Entries) {
                if ($hashes.ContainsKey($entry.FullName)) { throw "$file has more than one entry named $($entry.FullName) (ignoring case)." }
                $stream = $entry.Open()
                try { $hashes[$entry.FullName] = [BitConverter]::ToString($sha.ComputeHash($stream)) } finally { $stream.Dispose() }
            }
            $hashes.Remove('.signature.p7s')
            $hashes
        } finally {
            $sha.Dispose()
            $zip.Dispose()
        }
    }
    return @(@($sets[0].Keys) + @($sets[1].Keys) | Sort-Object -Unique | Where-Object { $sets[0][$_] -ne $sets[1][$_] })
}

# Downloads the package from nuget.org and fails unless it is this one.
# Returns $false, without failing, if nuget.org doesn't serve it yet.
function Test-HkdfGuardPublishedPackage {
    param(
        [Parameter(Mandatory)][string]$Package,
        [Parameter(Mandatory)][string]$Id,
        [Parameter(Mandatory)][string]$Version
    )
    $lowerId = $Id.ToLowerInvariant(); $lowerVersion = $Version.ToLowerInvariant()
    $published = Join-Path ([IO.Path]::GetTempPath()) "published-$([Guid]::NewGuid().ToString('N')).nupkg"
    try {
        try {
            Invoke-WebRequest -UseBasicParsing -TimeoutSec 120 -OutFile $published `
                -Uri "https://api.nuget.org/v3-flatcontainer/$lowerId/$lowerVersion/$lowerId.$lowerVersion.nupkg" | Out-Null
        } catch {
            if ($_.Exception.Response -and [int]$_.Exception.Response.StatusCode -eq 404) { return $false }
            throw
        }
        $differ = @(Compare-HkdfGuardPackageEntries -Path $Package -OtherPath $published)
        if ($differ.Count -gt 0) {
            throw "nuget.org has $Id $Version, but not as this release built it ($($differ -join ', ') differ). Unlist it and investigate."
        }
        return $true
    } finally {
        if (Test-Path -LiteralPath $published) { Remove-Item -LiteralPath $published -Force }
    }
}

# Writes release-record.json into Assets. Every value is one a job reported;
# a package nuget.org wasn't reported to hold fails the record instead.
function New-HkdfGuardReleaseRecord {
    param(
        [Parameter(Mandatory)][string]$Assets,
        [Parameter(Mandatory)][string]$Version,
        [Parameter(Mandatory)][string]$Repository,
        [Parameter(Mandatory)][string]$Commit,
        [Parameter(Mandatory)][string]$RunId,
        [Parameter(Mandatory)][string]$TagObject,
        [Parameter(Mandatory)][string]$Branch,
        [Parameter(Mandatory)][string]$NuGetResults,
        [Parameter(Mandatory)][AllowEmptyString()][string]$Approvals,
        [Parameter(Mandatory)][string[]]$PackageIds
    )
    if ($TagObject -cnotmatch '^[0-9a-f]{40}$') { throw "No tag object was reported, so there is no signed tag to record." }
    $results = $NuGetResults | ConvertFrom-Json
    $nuget = [ordered]@{}
    foreach ($id in $PackageIds) {
        $result = [string]$results.$id
        if (@("pushed", "already-published-identical") -cnotcontains $result) { throw "The publish job didn't report $id as published (it reported '$result')." }
        $nuget[$id] = $result
    }
    # foreach, not a pipeline: Windows PowerShell pipes a JSON array on as one object.
    $granted = @()
    if ($Approvals) {
        foreach ($approval in ($Approvals | ConvertFrom-Json)) {
            $granted += [ordered]@{
                environments = @($approval.environments | ForEach-Object { $_.name })
                user         = $approval.user.login
                state        = $approval.state
            }
        }
    }
    $record = [ordered]@{
        schema_version         = 1
        release_version        = "v$Version"
        repository             = $Repository
        source_commit          = $Commit
        release_run            = $RunId
        tag                    = "v$Version"
        tag_object             = $TagObject
        tag_signature_verified = $true
        release_branch         = $Branch
        manifest_sha256        = (Get-FileHash -LiteralPath (Join-Path $Assets $script:HkdfGuardManifestName) -Algorithm SHA256).Hash.ToLowerInvariant()
        approvals              = $granted
        publishing             = [ordered]@{ nuget = $nuget }
    }
    Write-HkdfGuardJson -Value $record -Path (Join-Path $Assets "release-record.json")
}
