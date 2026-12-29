# Tests scripts/HkdfGuardRelease.ps1 without the network. Plain PowerShell (5.1 or 7), no Pester:
#   pwsh scripts/tests/HkdfGuardRelease.Tests.ps1
$ErrorActionPreference = "Stop"
$scripts = Split-Path -Parent $PSScriptRoot
. (Join-Path $scripts "HkdfGuardPackaging.ps1")
. (Join-Path $scripts "HkdfGuardRelease.ps1")
Add-Type -AssemblyName System.IO.Compression, System.IO.Compression.FileSystem

$work = Join-Path ([IO.Path]::GetTempPath()) ("hkdfguard-release-tests-" + [Guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Path $work | Out-Null

function Expect([string]$Name, [bool]$Condition) {
    if (-not $Condition) { throw "FAIL $Name" }
    Write-Host "ok $Name"
}
function Refuses([string]$Name, [string]$Text, [scriptblock]$Action) {
    $message = $null
    try { & $Action | Out-Null } catch { $message = $_.Exception.Message }
    if ($null -eq $message) { throw "FAIL ${Name}: it was accepted" }
    if (-not $message.Contains($Text)) { throw "FAIL ${Name}: unexpected error: $message" }
    Write-Host "ok $Name"
}

try {
    # The version
    foreach ($bad in "1.2", "v1.2.3", "1.2.3.4", "01.2.3", "1.2.3-", "1.2.3+x", "1.2.3`n", "1.2.3;x", "") {
        Refuses "version '$($bad.Trim())' is malformed" "is not vMAJOR.MINOR.PATCH" { ConvertFrom-HkdfGuardTag -Tag "v$bad" }
    }
    Expect "a pre-release version is read" ((ConvertFrom-HkdfGuardTag -Tag "v1.20.3-rc.1") -ceq "1.20.3-rc.1")

    $repo = Join-Path $work "repo"
    New-Item -ItemType Directory -Path (Join-Path $repo "docs") | Out-Null
    $props = Join-Path $repo "Directory.Build.props"
    $notes = Join-Path (Join-Path $repo "docs") "release-notes.md"
    Set-Content $props "<Project><PropertyGroup><Version>1.2.3</Version></PropertyGroup></Project>"
    Set-Content $notes "# Release notes`n`n## 1.2.3 (pre-release)"
    Assert-HkdfGuardReleaseVersion -RepoRoot $repo -Version "1.2.3"
    Refuses "a version the repository isn't at" "is at 1.2.3, not 1.2.4" { Assert-HkdfGuardReleaseVersion -RepoRoot $repo -Version "1.2.4" }
    Set-Content $notes "# Release notes`n`n## 1.2.30`n## 1.2.3-rc.1"
    Refuses "a version without release notes" "has no '## 1.2.3' heading" { Assert-HkdfGuardReleaseVersion -RepoRoot $repo -Version "1.2.3" }

    # The manifest
    $release = @{ Version = "1.2.3"; Repository = "o/r"; Commit = "a" * 40; RunId = "42" }
    $ids = "Pkg.A", "Pkg.B"
    $assets = Join-Path $work "assets"
    function Reset-Assets {
        if (Test-Path $assets) { Remove-Item -Recurse -Force $assets }
        New-Item -ItemType Directory -Path $assets | Out-Null
        foreach ($id in $ids) {
            foreach ($extension in "nupkg", "snupkg") {
                $file = Join-Path $assets "$id.1.2.3.$extension"
                Set-Content $file "$id $extension"
                Set-Content "$file.sha256" (Get-FileHash $file -Algorithm SHA256).Hash.ToLowerInvariant()
            }
        }
        New-HkdfGuardReleaseManifest -Assets $assets @release
    }
    function Edit-Manifest([scriptblock]$Edit) {
        $path = Join-Path $assets "release-manifest.json"
        $manifest = Get-Content $path -Raw | ConvertFrom-Json
        & $Edit $manifest
        Write-HkdfGuardJson -Value $manifest -Path $path
    }
    $check = { Assert-HkdfGuardReleaseManifest -Assets $assets -PackageIds $ids @release }

    Reset-Assets; & $check
    Refuses "another commit's manifest" "source.commit" { Assert-HkdfGuardReleaseManifest -Assets $assets -PackageIds $ids -Version "1.2.3" -Repository "o/r" -Commit ("b" * 40) -RunId "42" }
    Refuses "another run's manifest" "build_run" { Assert-HkdfGuardReleaseManifest -Assets $assets -PackageIds $ids -Version "1.2.3" -Repository "o/r" -Commit ("a" * 40) -RunId "43" }
    Refuses "a project without a package" "doesn't name Pkg.C" { Assert-HkdfGuardReleaseManifest -Assets $assets -PackageIds ($ids + "Pkg.C") @release }
    Set-Content (Join-Path $assets "Pkg.A.1.2.3.nupkg") "changed"
    Refuses "a changed package" "but the release manifest names" $check
    Reset-Assets; Remove-Item (Join-Path $assets "Pkg.B.1.2.3.snupkg")
    Refuses "a missing package" "is missing" $check
    Reset-Assets; Set-Content (Join-Path $assets "extra.nupkg") "x"
    Refuses "an extra file" "Unexpected files" $check
    Reset-Assets; Set-Content (Join-Path $assets "Pkg.A.1.2.3.nupkg.sha256") ("0" * 64)
    Refuses "a wrong .sha256 file" "doesn't match" $check
    Reset-Assets; Edit-Manifest { param($m) $m.artifacts = @($m.artifacts | Select-Object -Skip 1) }
    Refuses "a manifest that leaves one out" "doesn't name Pkg.A" $check
    Reset-Assets; Edit-Manifest { param($m) $m.artifacts = @($m.artifacts) + $m.artifacts[0] }
    Refuses "a manifest that names one twice" "twice" $check
    Reset-Assets; Edit-Manifest { param($m) $m.artifacts[0].name = "../Pkg.A.1.2.3.nupkg" }
    Refuses "a manifest that names a path" "isn't one of this release's packages" $check
    Reset-Assets; Edit-Manifest { param($m) $m.artifacts[0].sha256 = "" }
    Refuses "a manifest without a digest" "no valid SHA-256" $check
    Reset-Assets; Set-Content (Join-Path $assets "release-manifest.json") "{"
    Refuses "a malformed manifest" "not valid JSON" $check
    Reset-Assets; Remove-Item (Join-Path $assets "release-manifest.json")
    Refuses "no manifest" "There is no" $check

    # Comparing with what nuget.org serves
    function New-Package([string]$Name, [object[]]$Entries) {
        $path = Join-Path $work $Name
        $zip = [IO.Compression.ZipFile]::Open($path, [IO.Compression.ZipArchiveMode]::Create)
        try {
            foreach ($entry in $Entries) {
                $writer = New-Object IO.StreamWriter ($zip.CreateEntry($entry[0]).Open())
                try { $writer.Write($entry[1]) } finally { $writer.Dispose() }
            }
        } finally { $zip.Dispose() }
        return $path
    }
    $ours = New-Package "ours.zip" @(@("a.nuspec", "1"), @("lib/a.dll", "2"))
    $same = New-Package "same.zip" @(@("lib/a.dll", "2"), @("a.nuspec", "1"), @(".signature.p7s", "s"))
    $other = New-Package "other.zip" @(@("a.nuspec", "1"), @("lib/a.dll", "3"), @("tools/x.ps1", "4"))
    $twice = New-Package "twice.zip" @(@("a.nuspec", "1"), @("A.nuspec", "2"))
    Expect "nuget.org's signature is ignored" (@(Compare-HkdfGuardPackageEntries $ours $same).Count -eq 0)
    Expect "changed and added entries are named" ((@(Compare-HkdfGuardPackageEntries $ours $other) -join ",") -ceq "lib/a.dll,tools/x.ps1")
    Refuses "an entry name used twice" "more than one entry" { Compare-HkdfGuardPackageEntries $ours $twice }

    # Versions already on nuget.org
    & {
        function Get-HkdfGuardPublishedVersions { param($Id) if ($Id -eq "Pkg.B") { "1.0.0", "1.2.3" } else { "1.0.0" } }
        Refuses "a version nuget.org has" "already has 1.2.3 of Pkg.B" { Assert-HkdfGuardVersionUnpublished -PackageIds $ids -Version "1.2.3" }
        Assert-HkdfGuardVersionUnpublished -PackageIds $ids -Version "1.2.4"
    }

    # The build output the tests ran against
    $built = Join-Path $repo "src/A/bin/Release/net10.0"
    $object = Join-Path $repo "src/A/obj/A.txt"
    New-Item -ItemType Directory -Force -Path $built, (Split-Path -Parent $object) | Out-Null
    $assembly = Join-Path $built "A.dll"
    Set-Content $object "object"
    & {
        function Invoke-HkdfGuardTest { param($RepoRoot) & $script:testRun }
        foreach ($case in @{ Name = "changes a file"; Run = { Set-Content $assembly "tampered" } },
            @{ Name = "adds a file"; Run = { Set-Content (Join-Path $built "B.dll") "added" } },
            @{ Name = "removes a file"; Run = { Remove-Item $object } }) {
            Set-Content $assembly "built"
            $script:testRun = $case.Run
            Refuses "a test run that $($case.Name)" "changed the build output" { Invoke-HkdfGuardTestUnchanged -RepoRoot $repo }
        }
        $script:testRun = { }
        Invoke-HkdfGuardTestUnchanged -RepoRoot $repo
        Write-Host "ok a test run that changes nothing"
    }

    # The record
    Reset-Assets
    $approvals = '[{"state":"approved","environments":[{"name":"release"}],"user":{"login":"me"}},{"state":"approved","environments":[{"name":"nuget"}],"user":{"login":"me"}}]'
    $record = @{ Assets = $assets; PackageIds = $ids; TagObject = "c" * 40; Branch = "release/1.2.3"; Approvals = $approvals }
    New-HkdfGuardReleaseRecord @record @release -NuGetResults '{"Pkg.A":"pushed","Pkg.B":"already-published-identical"}'
    $written = Get-Content (Join-Path $assets "release-record.json") -Raw | ConvertFrom-Json
    Expect "the record names the branch" ($written.release_branch -ceq "release/1.2.3")
    Expect "the record has each package" ($written.publishing.nuget.'Pkg.A' -ceq "pushed" -and $written.publishing.nuget.'Pkg.B' -ceq "already-published-identical")
    Expect "the record has both approvals" (@($written.approvals).Count -eq 2 -and $written.approvals[1].environments[0] -ceq "nuget" -and $written.approvals[1].user -ceq "me")
    Refuses "a package nobody reported" "didn't report Pkg.B" { New-HkdfGuardReleaseRecord @record @release -NuGetResults '{"Pkg.A":"pushed"}' }
    $record.TagObject = "none"
    Refuses "no tag" "no signed tag" { New-HkdfGuardReleaseRecord @record @release -NuGetResults '{"Pkg.A":"pushed","Pkg.B":"pushed"}' }

    Write-Host "All release tests passed."
} finally {
    Remove-Item -Recurse -Force $work
}
