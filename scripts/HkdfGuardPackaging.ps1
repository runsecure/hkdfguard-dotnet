<#
.SYNOPSIS
    Build, pack and package-verification helpers for this repository's NuGet
    packages, shared by the local signed build (Build-Signed.ps1) and the
    GitHub Actions workflows. Dot-source this file; it defines functions and
    does nothing on its own:

        . (Join-Path $PSScriptRoot "HkdfGuardPackaging.ps1")

.DESCRIPTION
    Every project under src\ is a package. The order of a signed release is:

      1. Invoke-HkdfGuardBuild      restore (locked), build Release, test
      2. Get-HkdfGuardBuiltAssemblies
                                    the assemblies built from this repository,
                                    in bin\, which is where `dotnet pack`
                                    takes them from - sign these
                                    (Invoke-ArtifactSigning in ArtifactSigning.ps1)
      3. Invoke-HkdfGuardPack       pack --no-build, so the packages carry the
                                    signed assemblies
      4. Assert-HkdfGuardPackagesSigned
                                    open every package and verify every
                                    assembly in it, as shipped

    Works in Windows PowerShell 5.1 and PowerShell 7.
#>

$script:HkdfGuardConfiguration = "Release"

# The release version from a tag: v1.2.3 -> 1.2.3, v1.2.3-rc.1 -> 1.2.3-rc.1.
function ConvertFrom-HkdfGuardTag {
    param([Parameter(Mandatory)][string]$Tag)
    if ($Tag -notmatch '^v((0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(-[0-9A-Za-z]+(\.[0-9A-Za-z]+)*)?)\z') {
        throw "Tag '$Tag' is not vMAJOR.MINOR.PATCH, optionally with a pre-release suffix such as -rc.1."
    }
    return $Matches[1]
}

# True for a version published as a GitHub pre-release: any 0.x version, or
# one with a pre-release suffix.
function Test-HkdfGuardPrerelease {
    param([Parameter(Mandatory)][string]$Version)
    return ($Version -like "0.*" -or $Version -like "*-*")
}

# The packable projects: every project directly under src\.
function Get-HkdfGuardPackableProjects {
    param([Parameter(Mandatory)][string]$RepoRoot)
    $projects = @(Get-ChildItem (Join-Path $RepoRoot "src") -Directory |
        ForEach-Object { Get-ChildItem $_.FullName -Filter *.csproj -File } |
        Sort-Object Name)
    if ($projects.Count -eq 0) { throw "No projects found under $RepoRoot\src" }
    return $projects
}

function Invoke-Dotnet {
    param([Parameter(Mandatory)][string[]]$Arguments)
    Write-Host "dotnet $($Arguments -join ' ')"
    # To the console, never into the caller's return value: a function that
    # returns paths must return only paths.
    & dotnet @Arguments | Out-Host
    if ($LASTEXITCODE -ne 0) { throw "dotnet $($Arguments[0]) failed (exit $LASTEXITCODE)" }
}

# Restores exactly the locked dependency graph, builds the whole solution in
# Release with the version stamped in, and runs the tests.
function Invoke-HkdfGuardBuild {
    param(
        [Parameter(Mandatory)][string]$RepoRoot,
        [Parameter(Mandatory)][string]$Version,
        [switch]$SkipTests
    )
    $solution = Join-Path $RepoRoot "HkdfGuard.sln"
    Invoke-Dotnet @("restore", $solution, "--locked-mode")
    Invoke-Dotnet @("build", $solution, "--configuration", $script:HkdfGuardConfiguration, "--no-restore",
        "-p:Version=$Version", "-nologo")
    if (-not $SkipTests) {
        Invoke-HkdfGuardTest -RepoRoot $RepoRoot
    }
}

# Runs the tests against the existing Release build. Separate from the build
# so CI can upload the build output first: test code and its dependencies
# then run only after what will be signed has been captured.
function Invoke-HkdfGuardTest {
    param([Parameter(Mandatory)][string]$RepoRoot)
    $solution = Join-Path $RepoRoot "HkdfGuard.sln"
    Invoke-Dotnet @("test", $solution, "--configuration", $script:HkdfGuardConfiguration, "--no-build", "-nologo")
}

# Invoke-HkdfGuardTest, then fails unless every file the build left under
# src\*\bin and src\*\obj is as it was before: none changed, added or removed.
function Invoke-HkdfGuardTestUnchanged {
    param([Parameter(Mandatory)][string]$RepoRoot)
    $before = Get-HkdfGuardFilesDigest -Root $RepoRoot -Files (Get-HkdfGuardBuildOutputFiles -RepoRoot $RepoRoot)
    Invoke-HkdfGuardTest -RepoRoot $RepoRoot
    $after = Get-HkdfGuardFilesDigest -Root $RepoRoot -Files (Get-HkdfGuardBuildOutputFiles -RepoRoot $RepoRoot)
    if ($after -ne $before) {
        throw "The tests changed the build output under src (digest $after, was $before), so it isn't signed."
    }
}

# Every assembly built from this repository that ships: <Project>.dll in each
# packable project's bin\Release\<tfm>\, for every target framework. Fails if
# a project has none. Dependencies and framework assemblies are never listed.
function Get-HkdfGuardBuiltAssemblies {
    param([Parameter(Mandatory)][string]$RepoRoot)
    $assemblies = @()
    foreach ($project in Get-HkdfGuardPackableProjects -RepoRoot $RepoRoot) {
        $name = $project.BaseName
        $bin = Join-Path $project.DirectoryName "bin\$($script:HkdfGuardConfiguration)"
        $found = @(Get-ChildItem $bin -Directory -ErrorAction SilentlyContinue |
            ForEach-Object { Join-Path $_.FullName "$name.dll" } |
            Where-Object { Test-Path $_ })
        if ($found.Count -eq 0) { throw "No built $name.dll under $bin. Build first." }
        $assemblies += $found
    }
    return $assemblies
}

# Packs every packable project from its existing build output (no rebuild),
# with symbols, into OutputDirectory. Returns the .nupkg paths; the matching
# .snupkg files sit beside them.
function Invoke-HkdfGuardPack {
    param(
        [Parameter(Mandatory)][string]$RepoRoot,
        [Parameter(Mandatory)][string]$Version,
        [Parameter(Mandatory)][string]$OutputDirectory
    )
    if (Test-Path $OutputDirectory) { Remove-Item -Recurse -Force $OutputDirectory }
    New-Item -ItemType Directory -Force -Path $OutputDirectory | Out-Null
    $packages = @()
    foreach ($project in Get-HkdfGuardPackableProjects -RepoRoot $RepoRoot) {
        Invoke-Dotnet @("pack", $project.FullName, "--configuration", $script:HkdfGuardConfiguration,
            "--no-build", "--no-restore", "-p:Version=$Version", "--output", $OutputDirectory, "-nologo")
        $package = Join-Path $OutputDirectory "$($project.BaseName).$Version.nupkg"
        if (-not (Test-Path $package)) { throw "dotnet pack did not produce $package" }
        if (-not (Test-Path ([IO.Path]::ChangeExtension($package, ".snupkg")))) {
            throw "dotnet pack did not produce the symbols package for $package"
        }
        $packages += $package
    }
    return $packages
}

# One SHA-256 over a set of files: a line "<sha256>  <path>" for each, path
# relative to Root with '/' separators, sorted ordinally, then hashed together.
# The release jobs pass it from the job that uploads an artifact to every job
# that downloads it, as a job output: any job in a run can delete an artifact
# and upload another under its name, so a download is checked against the
# digest the uploading job computed before it uploaded.
function Get-HkdfGuardFilesDigest {
    param(
        [Parameter(Mandatory)][string]$Root,
        [Parameter(Mandatory)][AllowEmptyCollection()][string[]]$Files
    )
    if ($Files.Count -eq 0) { throw "No files to digest under $Root." }
    $rootFull = [IO.Path]::GetFullPath($Root).TrimEnd('\', '/')
    $lines = New-Object 'System.Collections.Generic.List[string]'
    foreach ($file in $Files) {
        $full = [IO.Path]::GetFullPath($file)
        if (-not $full.StartsWith($rootFull + [IO.Path]::DirectorySeparatorChar, [StringComparison]::OrdinalIgnoreCase)) {
            throw "$file is not under $Root."
        }
        $relative = $full.Substring($rootFull.Length + 1).Replace('\', '/')
        $hash = (Get-FileHash -LiteralPath $full -Algorithm SHA256).Hash.ToLowerInvariant()
        $lines.Add("$hash  $relative")
    }
    $sorted = $lines.ToArray()
    [Array]::Sort($sorted, [StringComparer]::Ordinal)
    $bytes = [Text.Encoding]::UTF8.GetBytes(($sorted -join "`n") + "`n")
    $sha = [Security.Cryptography.SHA256]::Create()
    try {
        return ([BitConverter]::ToString($sha.ComputeHash($bytes)) -replace '-', '').ToLowerInvariant()
    } finally {
        $sha.Dispose()
    }
}

# Every file under Path that actions/upload-artifact uploads by default: not
# one whose name, or a folder's name between Path and it, starts with '.'
# (include-hidden-files is false). obj\ holds such files, so the digest of what
# was uploaded and of what is downloaded must both leave them out.
function Get-HkdfGuardTreeFiles {
    param([Parameter(Mandatory)][string]$Path)
    $root = [IO.Path]::GetFullPath($Path).TrimEnd('\', '/')
    return @(Get-ChildItem -LiteralPath $Path -Recurse -File -Force | Where-Object {
        $relative = $_.FullName.Substring($root.Length + 1)
        -not ($relative -split '[\\/]' | Where-Object { $_.StartsWith('.') })
    } | Select-Object -ExpandProperty FullName)
}

# What build.yml uploads as unsigned-build: every file under src\*\bin and src\*\obj.
function Get-HkdfGuardBuildOutputFiles {
    param([Parameter(Mandatory)][string]$RepoRoot)
    $files = @()
    foreach ($project in Get-ChildItem (Join-Path $RepoRoot "src") -Directory) {
        foreach ($folder in "bin", "obj") {
            $path = Join-Path $project.FullName $folder
            if (Test-Path -LiteralPath $path) { $files += Get-HkdfGuardTreeFiles -Path $path }
        }
    }
    return $files
}

# Fails unless Files digest to Expected (Get-HkdfGuardFilesDigest): a download
# is exactly what the job that uploaded it uploaded.
function Assert-HkdfGuardFilesDigest {
    param(
        [Parameter(Mandatory)][string]$Root,
        [Parameter(Mandatory)][AllowEmptyCollection()][string[]]$Files,
        [Parameter(Mandatory)][AllowEmptyString()][string]$Expected,
        [Parameter(Mandatory)][string]$What
    )
    if ($Expected -notmatch '^[0-9a-f]{64}$') { throw "No digest was passed on for $What, so the download can't be checked." }
    $actual = Get-HkdfGuardFilesDigest -Root $Root -Files $Files
    if ($actual -ne $Expected) {
        throw "$What is not what its job uploaded (digest $actual, expected $Expected): the artifact was replaced."
    }
    Write-Host "$What matches the digest its job computed ($Expected)."
}

# Opens every package (.nupkg, and the .snupkg beside it) and fails unless it
# holds only what `dotnet pack` puts there for one of these projects - and so
# nothing the pack job could have added: no build\ or buildTransitive\ targets
# that would run in every consumer's build, no tools\, analyzers\ or
# contentFiles\, no assembly but the project's own. Its nuspec must name the
# package's own id and Version (and Commit, if given) and depend only on
# sibling packages at Version or on the project's own direct dependencies at
# the version its packages.lock.json requests, with exclude="Build,Analyzers".
# No entry name may appear twice, ignoring case.
function Assert-HkdfGuardPackageContents {
    param(
        [Parameter(Mandatory)][string[]]$Packages,
        [Parameter(Mandatory)][string]$RepoRoot,
        [Parameter(Mandatory)][string]$Version,
        [string]$Commit
    )
    Add-Type -AssemblyName System.IO.Compression, System.IO.Compression.FileSystem
    $siblings = @(Get-HkdfGuardPackableProjects -RepoRoot $RepoRoot | ForEach-Object { $_.BaseName })
    $readme = [IO.File]::ReadAllBytes((Join-Path (Join-Path (Join-Path $RepoRoot "build") "package") "README.md"))
    foreach ($package in $Packages) {
        $name = [IO.Path]::GetFileName($package)
        $suffix = ".$Version.nupkg"
        if (-not $name.EndsWith($suffix, [StringComparison]::Ordinal)) { throw "$name is not a $Version package." }
        $id = $name.Substring(0, $name.Length - $suffix.Length)
        if ($siblings -cnotcontains $id) { throw "$name is not the package of a project under src." }
        $direct = Get-HkdfGuardDirectDependencies -LockFile (Join-Path (Join-Path (Join-Path $RepoRoot "src") $id) "packages.lock.json")

        $frameworks = Assert-HkdfGuardPackageEntries -Path $package -Id $id -Version $Version -Commit $Commit `
            -Symbols:$false -Readme $readme -Siblings $siblings -Direct $direct
        $symbols = [IO.Path]::ChangeExtension($package, ".snupkg")
        $symbolFrameworks = Assert-HkdfGuardPackageEntries -Path $symbols -Id $id -Version $Version -Commit $Commit `
            -Symbols:$true -Readme $readme -Siblings $siblings -Direct $direct
        if ((@($frameworks) -join ';') -cne (@($symbolFrameworks) -join ';')) {
            throw "$name is for $($frameworks -join ', ') but its symbols package for $($symbolFrameworks -join ', ')."
        }
    }
    Write-Host "$($Packages.Count) package(s) and their symbols packages hold only what pack puts there."
}

# A project's direct package dependencies, from its lock file: "<tfm>|<id, lower case>" -> requested range.
function Get-HkdfGuardDirectDependencies {
    param([Parameter(Mandatory)][string]$LockFile)
    if (-not (Test-Path -LiteralPath $LockFile)) { throw "No lock file at $LockFile." }
    $lock = Get-Content -LiteralPath $LockFile -Raw | ConvertFrom-Json
    $direct = @{}
    foreach ($framework in $lock.dependencies.PSObject.Properties) {
        foreach ($dependency in $framework.Value.PSObject.Properties) {
            if ($dependency.Value.type -eq "Direct") {
                $direct["$($framework.Name)|$($dependency.Name.ToLowerInvariant())"] = [string]$dependency.Value.requested
            }
        }
    }
    return $direct
}

# Checks one .nupkg or .snupkg (Symbols) against the allow-list above; returns
# its target frameworks, sorted.
function Assert-HkdfGuardPackageEntries {
    param(
        [Parameter(Mandatory)][string]$Path,
        [Parameter(Mandatory)][string]$Id,
        [Parameter(Mandatory)][string]$Version,
        [string]$Commit,
        [switch]$Symbols,
        [Parameter(Mandatory)][byte[]]$Readme,
        [Parameter(Mandatory)][string[]]$Siblings,
        [Parameter(Mandatory)][hashtable]$Direct
    )
    $name = [IO.Path]::GetFileName($Path)
    if (-not (Test-Path -LiteralPath $Path)) { throw "$name is missing." }
    $escaped = [Regex]::Escape($Id)
    $libPattern = if ($Symbols) { "^lib/(net\d+\.\d+)/$escaped\.pdb$" } else { "^lib/(net\d+\.\d+)/$escaped\.dll$" }
    $zip = [IO.Compression.ZipFile]::OpenRead((Resolve-Path -LiteralPath $Path).Path)
    try {
        $seen = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
        $frameworks = New-Object 'System.Collections.Generic.List[string]'
        $nuspec = $null
        $readmeFound = $false
        $properties = 0
        foreach ($entry in $zip.Entries) {
            $entryName = $entry.FullName
            if (-not $seen.Add($entryName)) { throw "$name has more than one entry named $entryName (ignoring case)." }
            if ($entryName -ceq "[Content_Types].xml" -or $entryName -ceq "_rels/.rels") { continue }
            if ($entryName -cmatch '^package/services/metadata/core-properties/[0-9A-Za-z]+\.psmdcp$') { $properties++; continue }
            if ($entryName -ceq "$Id.nuspec") { $nuspec = $entry; continue }
            if ($entryName -cmatch $libPattern) { $frameworks.Add($Matches[1]); continue }
            if (-not $Symbols -and $entryName -ceq "README.md") {
                $stream = $entry.Open()
                try {
                    $buffer = New-Object IO.MemoryStream
                    $stream.CopyTo($buffer)
                } finally { $stream.Dispose() }
                $sha = [Security.Cryptography.SHA256]::Create()
                try {
                    $same = [BitConverter]::ToString($sha.ComputeHash($buffer.ToArray())) -ceq [BitConverter]::ToString($sha.ComputeHash($Readme))
                } finally { $sha.Dispose() }
                if (-not $same) {
                    throw "$name has a README.md that isn't build\package\README.md."
                }
                $readmeFound = $true
                continue
            }
            throw "$name has an entry pack doesn't put there: $entryName"
        }
        if ($null -eq $nuspec) { throw "$name has no $Id.nuspec." }
        if ($frameworks.Count -eq 0) { throw "$name has no lib/<tfm>/$Id$(if ($Symbols) { '.pdb' } else { '.dll' })." }
        if ($properties -gt 1) { throw "$name has more than one core-properties part." }
        if (-not $Symbols -and -not $readmeFound) { throw "$name has no README.md." }

        $settings = New-Object Xml.XmlReaderSettings
        $settings.DtdProcessing = [Xml.DtdProcessing]::Prohibit
        $settings.XmlResolver = $null
        $stream = $nuspec.Open()
        try {
            $reader = [Xml.XmlReader]::Create($stream, $settings)
            $xml = New-Object Xml.XmlDocument
            $xml.XmlResolver = $null
            $xml.Load($reader)
        } finally { $stream.Dispose() }
        Assert-HkdfGuardNuspec -Xml $xml -Name $name -Id $Id -Version $Version -Commit $Commit -Symbols:$Symbols `
            -Frameworks $frameworks.ToArray() -Siblings $Siblings -Direct $Direct
    } finally {
        $zip.Dispose()
    }
    $sorted = $frameworks.ToArray()
    [Array]::Sort($sorted, [StringComparer]::Ordinal)
    return $sorted
}

function Assert-HkdfGuardNuspec {
    param(
        [Parameter(Mandatory)][Xml.XmlDocument]$Xml,
        [Parameter(Mandatory)][string]$Name,
        [Parameter(Mandatory)][string]$Id,
        [Parameter(Mandatory)][string]$Version,
        [string]$Commit,
        [switch]$Symbols,
        [Parameter(Mandatory)][string[]]$Frameworks,
        [Parameter(Mandatory)][string[]]$Siblings,
        [Parameter(Mandatory)][hashtable]$Direct
    )
    $root = $Xml.DocumentElement
    $children = @($root.ChildNodes | Where-Object { $_.NodeType -eq [Xml.XmlNodeType]::Element })
    if ($root.LocalName -cne "package" -or $children.Count -ne 1 -or $children[0].LocalName -cne "metadata") {
        throw "$Name's nuspec is not a package holding metadata alone."
    }
    $allowed = if ($Symbols) {
        @("id", "version", "description", "projectUrl", "tags", "repository", "dependencies", "packageTypes")
    } else {
        @("id", "version", "authors", "license", "licenseUrl", "readme", "description", "projectUrl", "tags", "repository", "dependencies")
    }
    $metadata = @{}
    foreach ($element in @($children[0].ChildNodes | Where-Object { $_.NodeType -eq [Xml.XmlNodeType]::Element })) {
        if ($allowed -cnotcontains $element.LocalName) { throw "$Name's nuspec has a <$($element.LocalName)> element pack doesn't write." }
        if ($metadata.ContainsKey($element.LocalName)) { throw "$Name's nuspec has more than one <$($element.LocalName)>." }
        $metadata[$element.LocalName] = $element
    }
    if (-not $metadata.ContainsKey("id") -or $metadata["id"].InnerText -cne $Id) { throw "$Name's nuspec doesn't name the package $Id." }
    if (-not $metadata.ContainsKey("version") -or $metadata["version"].InnerText -cne $Version) { throw "$Name's nuspec isn't version $Version." }
    if ($Commit -and (-not $metadata.ContainsKey("repository") -or $metadata["repository"].GetAttribute("commit") -cne $Commit)) {
        throw "$Name's nuspec doesn't name the commit being released ($Commit)."
    }
    if ($Symbols) {
        $types = @(if ($metadata.ContainsKey("packageTypes")) { $metadata["packageTypes"].ChildNodes | Where-Object { $_.NodeType -eq [Xml.XmlNodeType]::Element } })
        if ($types.Count -ne 1 -or $types[0].LocalName -cne "packageType" -or $types[0].GetAttribute("name") -cne "SymbolsPackage") {
            throw "$Name's nuspec isn't of the SymbolsPackage type alone."
        }
    }
    if (-not $metadata.ContainsKey("dependencies")) { return }
    foreach ($group in @($metadata["dependencies"].ChildNodes | Where-Object { $_.NodeType -eq [Xml.XmlNodeType]::Element })) {
        $framework = $group.GetAttribute("targetFramework")
        if ($group.LocalName -cne "group" -or $Frameworks -cnotcontains $framework) {
            throw "$Name's nuspec has dependencies for a framework it has no assembly for ($framework)."
        }
        foreach ($dependency in @($group.ChildNodes | Where-Object { $_.NodeType -eq [Xml.XmlNodeType]::Element })) {
            $attributes = @($dependency.Attributes | ForEach-Object { $_.LocalName } | Sort-Object)
            $dependencyId = $dependency.GetAttribute("id")
            $dependencyVersion = $dependency.GetAttribute("version")
            if ($dependency.LocalName -cne "dependency" -or ($attributes -join ',') -cne "exclude,id,version" -or
                $dependency.GetAttribute("exclude") -cne "Build,Analyzers") {
                throw "$Name's nuspec has a dependency on $dependencyId that isn't as pack writes one."
            }
            if ($Siblings -ccontains $dependencyId) {
                if ($dependencyVersion -cne $Version) { throw "$Name depends on $dependencyId $dependencyVersion, not $Version." }
                continue
            }
            $requested = $Direct["$framework|$($dependencyId.ToLowerInvariant())"]
            if (-not $requested) { throw "$Name depends on $dependencyId, which isn't a direct dependency in its lock file." }
            if ($requested -cne "[$dependencyVersion, )") {
                throw "$Name depends on $dependencyId $dependencyVersion, but its lock file requests $requested."
            }
        }
    }
}

# Opens every package and requires each assembly in it to carry a valid,
# timestamped Authenticode signature (signtool verify /pa /tw, then
# Get-AuthenticodeSignature) - checking the files that actually ship, not the
# copies in bin\. Also requires each package to contain its own assembly, so a
# package that somehow lost it can't pass by having nothing to check.
#
# With SignedAssembliesRoot (a folder laid out like the repository, holding
# src\<Project>\bin\Release\<tfm>\<Project>.dll as the signing step left it),
# each package's own assembly must also be byte-identical to the one signed
# there. Then a pack run elsewhere can't swap in a different HkdfGuard-signed
# build, such as an older release's.
function Assert-HkdfGuardPackagesSigned {
    param(
        [Parameter(Mandatory)][string[]]$Packages,
        [Parameter(Mandatory)] $Config,
        [string]$SignedAssembliesRoot
    )
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    $root = Join-Path ([IO.Path]::GetTempPath()) ("hkdfguard-verify-" + [Guid]::NewGuid().ToString("N"))
    try {
        $assemblies = @()
        foreach ($package in $Packages) {
            $id = [IO.Path]::GetFileNameWithoutExtension($package) -replace '\.\d+\.\d+\.\d+(-.+)?$', ''
            $dir = Join-Path $root ([IO.Path]::GetFileName($package))
            [IO.Compression.ZipFile]::ExtractToDirectory((Resolve-Path $package).Path, $dir)
            $inPackage = @(Get-ChildItem $dir -Recurse -File -Include *.dll, *.exe | Select-Object -ExpandProperty FullName)
            $own = @($inPackage | Where-Object { [IO.Path]::GetFileName($_) -eq "$id.dll" })
            if ($own.Count -eq 0) {
                throw "$package does not contain $id.dll"
            }
            if ($SignedAssembliesRoot) {
                foreach ($assembly in $own) {
                    $tfm = Split-Path -Leaf (Split-Path -Parent $assembly)
                    $signed = Join-Path $SignedAssembliesRoot "src\$id\bin\$($script:HkdfGuardConfiguration)\$tfm\$id.dll"
                    if (-not (Test-Path -LiteralPath $signed)) {
                        throw "$package has $id.dll for $tfm, but the signing step signed no such assembly ($signed)."
                    }
                    $packed = (Get-FileHash -LiteralPath $assembly -Algorithm SHA256).Hash
                    $expected = (Get-FileHash -LiteralPath $signed -Algorithm SHA256).Hash
                    if ($packed -ne $expected) {
                        throw "$package carries a $id.dll for $tfm (SHA-256 $packed) that is not the one the signing step signed ($expected)."
                    }
                }
            }
            $assemblies += $inPackage
        }
        Write-Host "Verifying $($assemblies.Count) assembly(ies) inside $($Packages.Count) package(s)..."
        Assert-ArtifactSignature -Files $assemblies -Config $Config
    } finally {
        if (Test-Path $root) { Remove-Item -Recurse -Force $root }
    }
}
