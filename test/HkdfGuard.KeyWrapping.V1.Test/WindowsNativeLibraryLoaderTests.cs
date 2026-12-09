using System.Diagnostics;
using System.Reflection.PortableExecutable;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Security;
using System.Security.AccessControl;
using System.Security.Principal;
using HkdfGuard.KeyWrapping.V1.Interop;
using HkdfGuard.KeyWrapping.V1.Test.TestHelpers;

namespace HkdfGuard.KeyWrapping.V1.Test;

[SupportedOSPlatform("windows")]
public class WindowsNativeLibraryLoaderTests
{
    private static readonly SecurityIdentifier System = new(WellKnownSidType.LocalSystemSid, null);
    private static readonly SecurityIdentifier Administrators = new(WellKnownSidType.BuiltinAdministratorsSid, null);
    private static readonly SecurityIdentifier TrustedInstaller = new("S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464");
    private static readonly SecurityIdentifier Users = new(WellKnownSidType.BuiltinUsersSid, null);

    // Carried by every Artifact Signing leaf, whoever the customer.
    private const string ArtifactSigningEku = "1.3.6.1.4.1.311.97.1.0";

    // The genuine signing certificate's EKUs.
    private static readonly string[] GenuineEkus =
        [ArtifactSigningEku, WindowsNativeLibraryLoader.CodeSigningEku, WindowsNativeLibraryLoader.ExpectedProfileEku];

    [WindowsFact]
    public void InstalledPath_IsTheFixedProgramFilesLocation()
    {
        var programFiles = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles);

        Assert.Equal(Path.Combine(programFiles, "HkdfGuard", "v1", "HkdfGuard.dll"), WindowsNativeLibraryLoader.InstalledPath);
    }

    [WindowsFact]
    public void Load_WhenTheFileIsMissing_ThrowsDllNotFound_NamingTheOnlySupportedPath()
    {
        var missing = Path.Combine(Path.GetTempPath(), $"hkdfguard-missing-{Guid.NewGuid():N}", "HkdfGuard.dll");

        var ex = Assert.Throws<DllNotFoundException>(() => WindowsNativeLibraryLoader.Load(missing, WindowsNativeLibraryLoader.ExpectedPublisher));

        Assert.Contains(missing, ex.Message);
    }

    [WindowsFact]
    public void Load_FromAUserWritableFolder_IsRefused_BeforeAnythingIsLoaded()
    {
        // The DLL-planting scenario: a correctly named file in a folder the current user controls.
        var dir = Directory.CreateTempSubdirectory("hkdfguard-plant-");
        try
        {
            var planted = Path.Combine(dir.FullName, WindowsNativeLibraryLoader.FileName);
            File.WriteAllBytes(planted, [0x4D, 0x5A]);

            Assert.Throws<SecurityException>(() => WindowsNativeLibraryLoader.Load(planted, WindowsNativeLibraryLoader.ExpectedPublisher));
        }
        finally
        {
            dir.Delete(recursive: true);
        }
    }

    [WindowsFact]
    public void VerifyTrustedOnly_TrustedOwnerAndReadOnlyForEveryoneElse_Passes()
    {
        var security = Security(owner: System,
            (System, FileSystemRights.FullControl),
            (Administrators, FileSystemRights.FullControl),
            (TrustedInstaller, FileSystemRights.FullControl),
            (Users, FileSystemRights.ReadAndExecute | FileSystemRights.Synchronize));

        WindowsNativeLibraryLoader.VerifyTrustedOnly(security, "test");
    }

    [WindowsTheory]
    [InlineData(FileSystemRights.WriteData)]
    [InlineData(FileSystemRights.AppendData)]
    [InlineData(FileSystemRights.WriteExtendedAttributes)]
    [InlineData(FileSystemRights.DeleteSubdirectoriesAndFiles)]
    [InlineData(FileSystemRights.Delete)]
    [InlineData(FileSystemRights.ChangePermissions)]
    [InlineData(FileSystemRights.TakeOwnership)]
    [InlineData(FileSystemRights.Modify)]
    public void VerifyTrustedOnly_AnyWriteRightForAnUntrustedPrincipal_IsRefused(FileSystemRights right)
    {
        var security = Security(owner: Administrators, (Users, right));

        var ex = Assert.Throws<SecurityException>(() => WindowsNativeLibraryLoader.VerifyTrustedOnly(security, "test"));

        Assert.Contains(Users.Value, ex.Message);
    }

    [WindowsTheory]
    [InlineData("GA")] // GENERIC_ALL
    [InlineData("GW")] // GENERIC_WRITE
    public void VerifyTrustedOnly_UnmappedGenericWriteForAnUntrustedPrincipal_IsRefused(string genericRight)
    {
        // FileSystemAccessRule won't construct generic rights, but a real descriptor can hold them.
        var security = new FileSecurity();
        security.SetSecurityDescriptorSddlForm($"O:SYD:(A;;FA;;;SY)(A;;{genericRight};;;AU)");

        Assert.Throws<SecurityException>(() => WindowsNativeLibraryLoader.VerifyTrustedOnly(security, "test"));
    }

    [WindowsFact]
    public void VerifyTrustedOnly_AnUntrustedOwner_IsRefused()
    {
        // An owner can always rewrite the ACL, whatever it currently says.
        var security = Security(owner: Users, (System, FileSystemRights.FullControl));

        Assert.Throws<SecurityException>(() => WindowsNativeLibraryLoader.VerifyTrustedOnly(security, "test"));
    }

    [WindowsFact]
    public void VerifyTrustedOnly_NoOwnerAtAll_IsRefused()
    {
        var security = new FileSecurity();
        security.SetSecurityDescriptorSddlForm("D:(A;;FA;;;SY)");

        var ex = Assert.Throws<SecurityException>(() => WindowsNativeLibraryLoader.VerifyTrustedOnly(security, "test"));

        Assert.Contains("an unknown principal", ex.Message);
    }

    [WindowsFact]
    public void VerifyTrustedOnly_AnOwnerSidWithNoAccount_IsRefused_AndNamedBySid()
    {
        // A SID that maps to no account here, e.g. left behind by a deleted user.
        var orphan = new SecurityIdentifier("S-1-5-21-1-2-3-4242");
        var security = Security(owner: orphan, (System, FileSystemRights.FullControl));

        var ex = Assert.Throws<SecurityException>(() => WindowsNativeLibraryLoader.VerifyTrustedOnly(security, "test"));

        Assert.Contains(orphan.Value, ex.Message);
    }

    [WindowsFact]
    public void VerifyTrustedOnly_InheritOnlyAndDenyEntries_AreIgnored()
    {
        // A folder like Program Files: Users get full control of what they create beneath it
        // (inherit-only, so not of the folder itself), plus an explicit Deny.
        var security = new DirectorySecurity();
        security.SetSecurityDescriptorSddlForm("O:SYD:(D;;FW;;;BU)(A;;FA;;;SY)(A;OICIIO;FA;;;BU)(A;;FR;;;BU)");

        WindowsNativeLibraryLoader.VerifyTrustedOnly(security, "test");
    }

    [WindowsFact]
    public void VerifyDriveRoot_ADefaultSystemDriveAcl_Passes()
    {
        // As a default C:\: Authenticated Users may create folders in the root (0x4, AD) and get
        // Modify on what they create (inherit-only) - neither lets them rename an existing folder.
        var security = new DirectorySecurity();
        security.SetSecurityDescriptorSddlForm("O:SYD:(A;OICI;FA;;;BA)(A;OICI;FA;;;SY)(A;OICI;0x1200a9;;;BU)(A;OICIIO;SDGXGWGR;;;AU)(A;;0x4;;;AU)");

        WindowsNativeLibraryLoader.VerifyDriveRoot(security, "C:\\");
    }

    [WindowsTheory]
    [InlineData("0x40")] // FILE_DELETE_CHILD: rename or delete any folder beneath, e.g. Program Files
    [InlineData("WD")]   // WRITE_DAC: grant itself delete-child
    [InlineData("WO")]   // WRITE_OWNER: take ownership, then the same
    [InlineData("GA")]   // GENERIC_ALL
    [InlineData("FA")]   // FILE_ALL_ACCESS
    public void VerifyDriveRoot_ARightThatCouldRenameAFolderBeneath_IsRefused(string right)
    {
        var security = new DirectorySecurity();
        security.SetSecurityDescriptorSddlForm($"O:SYD:(A;OICI;FA;;;SY)(A;;{right};;;BU)");

        var ex = Assert.Throws<SecurityException>(() => WindowsNativeLibraryLoader.VerifyDriveRoot(security, "C:\\"));

        Assert.Contains(Users.Value, ex.Message);
    }

    [WindowsTheory]
    [InlineData("0x1")] // FILE_ADD_FILE
    [InlineData("0x4")] // FILE_ADD_SUBDIRECTORY
    [InlineData("GW")]  // GENERIC_WRITE maps to neither delete-child nor ACL rights
    public void VerifyDriveRoot_RightsThatOnlyCreateNewEntries_AreAllowed(string right)
    {
        var security = new DirectorySecurity();
        security.SetSecurityDescriptorSddlForm($"O:SYD:(A;OICI;FA;;;SY)(A;;{right};;;BU)");

        WindowsNativeLibraryLoader.VerifyDriveRoot(security, "C:\\");
    }

    [WindowsFact]
    public void VerifyDriveRoot_AnUntrustedOwner_IsRefused()
    {
        var security = new DirectorySecurity();
        security.SetSecurityDescriptorSddlForm("O:BUD:(A;OICI;FA;;;SY)");

        Assert.Throws<SecurityException>(() => WindowsNativeLibraryLoader.VerifyDriveRoot(security, "C:\\"));
    }

    [WindowsTheory]
    [InlineData(Architecture.X64, Machine.Amd64)]
    [InlineData(Architecture.Arm64, Machine.Arm64)]
    [InlineData(Architecture.X86, Machine.I386)]
    public void VerifyImageKind_ADllForThisProcessArchitecture_Passes(Architecture process, Machine machine)
    {
        WindowsNativeLibraryLoader.VerifyImageKind("test", Characteristics.Dll | Characteristics.ExecutableImage, machine, process);
    }

    [WindowsFact]
    public void VerifyImageKind_AnExecutable_IsRefused()
    {
        // e.g. hkdfguard.exe renamed into place: signed by the same profile.
        var ex = Assert.Throws<SecurityException>(() =>
            WindowsNativeLibraryLoader.VerifyImageKind("test", Characteristics.ExecutableImage, Machine.Amd64, Architecture.X64));

        Assert.Contains("not a DLL", ex.Message);
    }

    [WindowsTheory]
    [InlineData(Architecture.X64, Machine.Arm64)]
    [InlineData(Architecture.Arm64, Machine.Amd64)]
    [InlineData(Architecture.X64, Machine.I386)]
    [InlineData(Architecture.Wasm, Machine.Unknown)] // no Windows PE machine for it at all
    public void VerifyImageKind_ADllForAnotherArchitecture_IsRefused(Architecture process, Machine machine)
    {
        Assert.Throws<SecurityException>(() =>
            WindowsNativeLibraryLoader.VerifyImageKind("test", Characteristics.Dll | Characteristics.ExecutableImage, machine, process));
    }

    [WindowsFact]
    public void VerifyImageKind_AFileThatIsNotAPeImage_FailsClosedWithSecurityException()
    {
        var path = Path.GetTempFileName();
        try
        {
            File.WriteAllBytes(path, [0x4D, 0x5A, 0x90, 0x00]);

            Assert.Throws<SecurityException>(() => WindowsNativeLibraryLoader.VerifyImageKind(path));
        }
        finally
        {
            File.Delete(path);
        }
    }

    [WindowsTheory]
    [InlineData(0, 9, 0)]
    [InlineData(0, 9, 1)]
    [InlineData(0, 10, 0)]
    [InlineData(1, 0, 0)]
    public void VerifyMinimumVersion_TheMinimumOrLater_Passes(int major, int minor, int patch)
    {
        WindowsNativeLibraryLoader.VerifyMinimumVersion("test", new Version(major, minor, patch));
    }

    [WindowsTheory]
    [InlineData(0, 8, 9)]
    [InlineData(0, 8, 65535)]
    [InlineData(0, 0, 0)]
    public void VerifyMinimumVersion_AnOlderVersion_IsRefused(int major, int minor, int patch)
    {
        var ex = Assert.Throws<SecurityException>(() => WindowsNativeLibraryLoader.VerifyMinimumVersion("test", new Version(major, minor, patch)));

        Assert.Contains("older than the minimum", ex.Message);
    }

    [WindowsFact]
    public void VerifyMinimumVersion_NoVersionResource_IsRefused()
    {
        var ex = Assert.Throws<SecurityException>(() => WindowsNativeLibraryLoader.VerifyMinimumVersion("test", null));

        Assert.Contains("no readable version resource", ex.Message);
    }

    [WindowsFact]
    public void ReadFileVersion_AFileWithNoVersionResource_IsNull()
    {
        var path = Path.GetTempFileName();
        try
        {
            File.WriteAllBytes(path, "MZ not really a PE image"u8.ToArray());

            Assert.Null(WindowsNativeLibraryLoader.ReadFileVersion(path));
        }
        finally
        {
            File.Delete(path);
        }
    }

    [InstalledWindowsLibraryFact]
    public void ReadFileVersion_TheInstalledLibrary_IsAtLeastTheMinimum()
    {
        var version = WindowsNativeLibraryLoader.ReadFileVersion(WindowsNativeLibraryLoader.InstalledPath);

        Assert.NotNull(version);
        WindowsNativeLibraryLoader.VerifyMinimumVersion(WindowsNativeLibraryLoader.InstalledPath, version);
    }

    [WindowsTheory]
    [InlineData(@"C:\Program Files\HkdfGuard\v1\HkdfGuard.dll")]
    [InlineData(@"c:\program files\hkdfguard\v1\hkdfguard.DLL")]
    [InlineData(@"\\?\C:\Program Files\HkdfGuard\v1\HkdfGuard.dll")]
    public void VerifyLoadedModule_TheVerifiedFileItself_Passes_WhateverItsCaseOrLongPathPrefix(string loaded)
    {
        WindowsNativeLibraryLoader.VerifyLoadedModule(@"C:\Program Files\HkdfGuard\v1\HkdfGuard.dll", loaded);
    }

    [WindowsTheory]
    [InlineData(@"C:\Users\someone\AppData\Local\Temp\HkdfGuard.dll")] // the same name, loaded earlier from elsewhere
    [InlineData(@"C:\app\app.exe.local\HkdfGuard.dll")] // DLL redirection
    [InlineData(@"C:\Program Files\HkdfGuard\v2\HkdfGuard.dll")]
    [InlineData(@"\\?\UNC\server\share\HkdfGuard.dll")]
    public void VerifyLoadedModule_AModuleMappedFromAnyOtherFile_IsRefused(string loaded)
    {
        const string verified = @"C:\Program Files\HkdfGuard\v1\HkdfGuard.dll";

        var ex = Assert.Throws<SecurityException>(() => WindowsNativeLibraryLoader.VerifyLoadedModule(verified, loaded));

        Assert.Contains(verified, ex.Message);
        Assert.Contains(loaded, ex.Message);
    }

    [InstalledWindowsLibraryFact]
    public void Load_TheInstalledLibrary_IsTheFileWindowsMapped()
    {
        var handle = WindowsNativeLibraryLoader.Load();

        // Worked out independently of the loader's own check: the process's module list.
        var module = global::System.Diagnostics.Process.GetCurrentProcess().Modules
            .Cast<global::System.Diagnostics.ProcessModule>()
            .Single(m => m.BaseAddress == handle);
        Assert.Equal(WindowsNativeLibraryLoader.InstalledPath, module.FileName, ignoreCase: true);
    }

    [InstalledWindowsLibraryFact]
    public void VerifyImageKind_TheInstalledLibrary_Passes()
    {
        WindowsNativeLibraryLoader.VerifyImageKind(WindowsNativeLibraryLoader.InstalledPath);
    }

    [InstalledWindowsLibraryFact]
    public void TheInstalledProvisioningTool_PassesTheSignerChecks_ButIsRefusedAsNotADll()
    {
        // Installed beside the library and signed under the same profile: only the image check
        // tells them apart.
        var tool = Path.Combine(Path.GetDirectoryName(WindowsNativeLibraryLoader.InstalledPath)!, "hkdfguard.exe");
        Assert.True(File.Exists(tool), $"{tool} is installed with the library.");

        WindowsNativeLibraryLoader.VerifySignature(tool, WindowsNativeLibraryLoader.ExpectedPublisher);
        Assert.Throws<SecurityException>(() => WindowsNativeLibraryLoader.VerifyImageKind(tool));
    }

    [WindowsFact]
    public void VerifyNotReparsePoint_AJunction_IsRefused()
    {
        // Junctions need no privilege to create, unlike symbolic links.
        var target = Directory.CreateTempSubdirectory("hkdfguard-target-");
        var junction = Path.Combine(Path.GetTempPath(), $"hkdfguard-junction-{Guid.NewGuid():N}");
        try
        {
            using (var mklink = Process.Start(new ProcessStartInfo("cmd.exe", $"/c mklink /J \"{junction}\" \"{target.FullName}\"")
                   { UseShellExecute = false, CreateNoWindow = true, RedirectStandardOutput = true })!)
            {
                mklink.WaitForExit();
                Assert.Equal(0, mklink.ExitCode);
            }

            Assert.Throws<SecurityException>(() => WindowsNativeLibraryLoader.VerifyNotReparsePoint(new DirectoryInfo(junction)));
            WindowsNativeLibraryLoader.VerifyNotReparsePoint(target);
        }
        finally
        {
            Directory.Delete(junction);
            target.Delete();
        }
    }

    [WindowsFact]
    public void VerifySignature_AnUnsignedFile_IsRefused()
    {
        var path = Path.GetTempFileName();
        try
        {
            File.WriteAllBytes(path, [0x4D, 0x5A, 0x90, 0x00]);

            Assert.Throws<SecurityException>(() => WindowsNativeLibraryLoader.VerifySignature(path, WindowsNativeLibraryLoader.ExpectedPublisher));
        }
        finally
        {
            File.Delete(path);
        }
    }

    [WindowsFact]
    public void VerifySignerIdentity_ThePinnedRootProfileAndPublisher_Passes()
    {
        VerifySignerIdentity(GenuineEkus);
    }

    [WindowsFact]
    public void VerifySignerIdentity_TheRootHashInLowerCase_Passes()
    {
        VerifySignerIdentity(GenuineEkus, rootSha256: WindowsNativeLibraryLoader.ExpectedRootSha256.ToLowerInvariant());
    }

    [WindowsFact]
    public void VerifySignerIdentity_AnotherRoot_IsRefused()
    {
        // e.g. a root a non-administrator added to their own CurrentUser\Root, issuing the same subject.
        var otherRoot = new string('A', 64);

        var ex = Assert.Throws<SecurityException>(() => VerifySignerIdentity(GenuineEkus, rootSha256: otherRoot));

        Assert.Contains(otherRoot, ex.Message);
    }

    [WindowsFact]
    public void VerifySignerIdentity_NoProfileEku_IsRefused()
    {
        var ex = Assert.Throws<SecurityException>(() =>
            VerifySignerIdentity([WindowsNativeLibraryLoader.CodeSigningEku, ArtifactSigningEku]));

        Assert.Contains(WindowsNativeLibraryLoader.ExpectedProfileEku, ex.Message);
    }

    [WindowsFact]
    public void VerifySignerIdentity_AnotherArtifactSigningProfile_IsRefused()
    {
        // Another Artifact Signing customer's leaf: same root, same shared EKU, its own profile EKU.
        var ex = Assert.Throws<SecurityException>(() =>
            VerifySignerIdentity([ArtifactSigningEku, WindowsNativeLibraryLoader.CodeSigningEku, "1.3.6.1.4.1.311.97.1.2.3.4"]));

        Assert.Contains(WindowsNativeLibraryLoader.ExpectedProfileEku, ex.Message);
    }

    [WindowsFact]
    public void VerifySignerIdentity_NoCodeSigningEku_IsRefused()
    {
        var ex = Assert.Throws<SecurityException>(() =>
            VerifySignerIdentity([ArtifactSigningEku, WindowsNativeLibraryLoader.ExpectedProfileEku]));

        Assert.Contains(WindowsNativeLibraryLoader.CodeSigningEku, ex.Message);
    }

    [WindowsFact]
    public void VerifySignerIdentity_NoEkusAtAll_IsRefused()
    {
        Assert.Throws<SecurityException>(() => VerifySignerIdentity([]));
    }

    [WindowsFact]
    public void VerifySignerIdentity_AnotherSubject_IsRefused_EvenWithThePinnedRootAndProfile()
    {
        var ex = Assert.Throws<SecurityException>(() => VerifySignerIdentity(GenuineEkus, leafSubject: "CN=Someone Else"));

        Assert.Contains("not the expected HkdfGuard publisher", ex.Message);
    }

    [WindowsFact]
    public void VerifySignature_WhenTheSignerCantBeRead_FailsClosedWithSecurityException()
    {
        var cause = new InvalidOperationException("no chain");

        var ex = Assert.Throws<SecurityException>(() =>
            WindowsNativeLibraryLoader.VerifySignature("test", WindowsNativeLibraryLoader.ExpectedPublisher, _ => throw cause));

        Assert.Same(cause, ex.InnerException);
    }

    [WindowsFact]
    public void VerifySignature_ASecurityExceptionFromTheReader_IsNotWrapped()
    {
        var refusal = new SecurityException("untrusted");

        var ex = Assert.Throws<SecurityException>(() =>
            WindowsNativeLibraryLoader.VerifySignature("test", WindowsNativeLibraryLoader.ExpectedPublisher, _ => throw refusal));

        Assert.Same(refusal, ex);
    }

    [WindowsFact]
    public void VerifySignature_AppliesTheSignerPolicyToWhatTheReaderReturns()
    {
        var signer = new WindowsNativeLibraryLoader.VerifiedSigner(
            WindowsNativeLibraryLoader.ExpectedPublisher, GenuineEkus, new string('A', 64));

        Assert.Throws<SecurityException>(() =>
            WindowsNativeLibraryLoader.VerifySignature("test", WindowsNativeLibraryLoader.ExpectedPublisher, _ => signer));
    }

    [InstalledWindowsLibraryFact]
    public void ReadVerifiedSigner_TheInstalledLibrary_ChainsToThePinnedRoot_WithTheProfileEku()
    {
        // The chain WinVerifyTrust validated, not one built separately.
        var signer = WindowsNativeLibraryLoader.ReadVerifiedSigner(WindowsNativeLibraryLoader.InstalledPath);

        Assert.Equal(WindowsNativeLibraryLoader.ExpectedPublisher, signer.LeafSubject);
        Assert.Equal(WindowsNativeLibraryLoader.ExpectedRootSha256, signer.RootSha256);
        Assert.Contains(WindowsNativeLibraryLoader.CodeSigningEku, signer.LeafEkuOids);
        Assert.Contains(WindowsNativeLibraryLoader.ExpectedProfileEku, signer.LeafEkuOids);
    }

    [InstalledWindowsLibraryFact]
    public void VerifyLocation_TheInstalledLibrary_Passes()
    {
        WindowsNativeLibraryLoader.VerifyLocation(WindowsNativeLibraryLoader.InstalledPath);
    }

    [InstalledWindowsLibraryFact]
    public void VerifySignature_TheInstalledLibrary_IsValidAndFromTheExpectedPublisher()
    {
        WindowsNativeLibraryLoader.VerifySignature(WindowsNativeLibraryLoader.InstalledPath, WindowsNativeLibraryLoader.ExpectedPublisher);
    }

    [InstalledWindowsLibraryFact]
    public void VerifySignature_ValidButFromAnotherPublisher_IsRefused()
    {
        var ex = Assert.Throws<SecurityException>(() =>
            WindowsNativeLibraryLoader.VerifySignature(WindowsNativeLibraryLoader.InstalledPath, "CN=Someone Else"));

        Assert.Contains("not the expected HkdfGuard publisher", ex.Message);
    }

    [InstalledWindowsLibraryFact]
    public void VerifySignature_ATamperedCopy_IsRefused()
    {
        var copy = Path.GetTempFileName();
        try
        {
            var bytes = File.ReadAllBytes(WindowsNativeLibraryLoader.InstalledPath);
            bytes[bytes.Length / 2] ^= 0xFF; // inside the signed image, not the signature itself
            File.WriteAllBytes(copy, bytes);

            Assert.Throws<SecurityException>(() => WindowsNativeLibraryLoader.VerifySignature(copy, WindowsNativeLibraryLoader.ExpectedPublisher));
        }
        finally
        {
            File.Delete(copy);
        }
    }

    [InstalledWindowsLibraryFact]
    public void Load_TheInstalledLibrary_ReturnsTheSameHandleEveryTime()
    {
        var first = WindowsNativeLibraryLoader.Load();
        var second = WindowsNativeLibraryLoader.Load();

        Assert.NotEqual(IntPtr.Zero, first);
        Assert.Equal(first, second);
    }

    [InstalledWindowsLibraryFact]
    public void Resolver_MapsTheWindowsLibraryToTheVerifiedInstall_SystemImportsToTheSystemDirectory_AndLeavesTheRestToTheDefault()
    {
        var assembly = typeof(NativeLibraryResolver).Assembly;

        Assert.Equal(WindowsNativeLibraryLoader.Load(),
            NativeLibraryResolver.Resolve(WindowsHkdfGuardKmsLibrary.LibraryName, assembly, null));
        Assert.NotEqual(IntPtr.Zero, NativeLibraryResolver.Resolve("wintrust.dll", assembly, null));
        Assert.Equal(IntPtr.Zero, NativeLibraryResolver.Resolve("not a library", assembly, null));
    }

    [InstalledWindowsLibraryFact]
    public void TheWindowsBinding_CallsIntoTheInstalledLibrary()
    {
        // A real native round trip through the resolver. No KEK is provisioned for this name, so
        // the library answers with an error status - which proves it loaded and ran.
        var library = new WindowsHkdfGuardKmsLibrary();

        var status = library.WrapDek(NativeTestEnvironment.UnprovisionedServiceName, new byte[32], new byte[512], out _);

        Assert.True(status < 0);
    }

    [InstalledWindowsLibraryFact]
    public void KekExists_AnswersForAnUnprovisionedService()
    {
        // hkdfguard_kek_exists, which the native tests use to tell "not provisioned yet" (skip)
        // from a real failure: for a service nobody provisioned there is no KEK, and any status
        // it reports instead is one the binding can describe.
        var (status, exists) = WindowsKekProbe.Query(NativeTestEnvironment.UnprovisionedServiceName);

        Assert.False(exists);
        Assert.True(status == AbstractHkdfGuardKmsLibrary.Ok || new WindowsHkdfGuardKmsLibrary().DescribeStatus(status) is not null, $"undescribed status {status}");
    }

    private static void VerifySignerIdentity(string[] leafEkuOids, string leafSubject = WindowsNativeLibraryLoader.ExpectedPublisher, string rootSha256 = WindowsNativeLibraryLoader.ExpectedRootSha256)
        => WindowsNativeLibraryLoader.VerifySignerIdentity("test", leafSubject, leafEkuOids, rootSha256, WindowsNativeLibraryLoader.ExpectedPublisher);

    private static FileSecurity Security(SecurityIdentifier owner, params (SecurityIdentifier Who, FileSystemRights Rights)[] allows)
    {
        var security = new FileSecurity();
        security.SetOwner(owner);
        foreach (var (who, rights) in allows)
            security.AddAccessRule(new FileSystemAccessRule(who, rights, AccessControlType.Allow));
        return security;
    }

    [WindowsFact]
    public void LoadWithSystem32Dependencies_WhenWindowsCannotLoadTheFile_ThrowsWithTheError()
    {
        var missing = Path.Combine(Path.GetTempPath(), $"hkdfguard-missing-{Guid.NewGuid():N}.dll");

        var ex = Assert.Throws<DllNotFoundException>(() => WindowsNativeLibraryLoader.LoadWithSystem32Dependencies(missing));

        Assert.Contains(missing, ex.Message);
        Assert.Contains("error 126", ex.Message); // ERROR_MOD_NOT_FOUND
    }

    [WindowsFact]
    public void LoadWithSystem32Dependencies_ResolvesALibrarysImports_FromSystem32Only()
    {
        // A copy of a system DLL outside System32, with a decoy of one of its imports beside it:
        // loaded with the altered search path NativeLibrary.Load uses for an absolute path, the
        // decoy - not a DLL at all - is tried first and the load fails, unless the process happens
        // to have the real import loaded already (wtsapi32's SspiCli and crypt32 often aren't).
        var folder = Directory.CreateTempSubdirectory("hkdfguard-imports-").FullName;
        try
        {
            var copy = Path.Combine(folder, "hkdfguard-copy-of-wtsapi32.dll");
            File.Copy(Path.Combine(Environment.SystemDirectory, "wtsapi32.dll"), copy);
            foreach (var import in ImportsOf(copy))
                File.WriteAllText(Path.Combine(folder, import), "not a DLL");

            var handle = WindowsNativeLibraryLoader.LoadWithSystem32Dependencies(copy);

            Assert.NotEqual(IntPtr.Zero, handle);
            NativeLibrary.Free(handle);
        }
        finally
        {
            Directory.Delete(folder, recursive: true);
        }
    }

    // The DLL names in a PE file's import table.
    private static List<string> ImportsOf(string path)
    {
        using var stream = File.OpenRead(path);
        using var reader = new System.Reflection.PortableExecutable.PEReader(stream);
        var directory = reader.PEHeaders.PEHeader!.ImportTableDirectory;
        var table = reader.GetSectionData(directory.RelativeVirtualAddress).GetReader();
        var names = new List<string>();
        while (true)
        {
            table.ReadUInt32(); table.ReadUInt32(); table.ReadUInt32();
            var nameAt = table.ReadInt32();
            table.ReadUInt32();
            if (nameAt == 0)
                return names;
            var name = reader.GetSectionData(nameAt).GetReader();
            var text = new System.Text.StringBuilder();
            for (var c = name.ReadByte(); c != 0; c = name.ReadByte())
                text.Append((char)c);
            names.Add(text.ToString());
        }
    }
}
