using System.Diagnostics;
using System.Security.AccessControl;
using HkdfGuard.SecureFile;
using HkdfGuard.SecureFile.Test.TestHelpers;

namespace HkdfGuard.SecureFile.Test;

/// <summary>
/// P-11 (27 December 2026 review): the Windows rules for a folder to write into. The policy runs on
/// every platform against folders described here; the last tests run it on real ones.
/// </summary>
public class WindowsFolderChecksTests
{
    private const string System = "S-1-5-18";
    private const string Administrators = "S-1-5-32-544";
    private const string TrustedInstaller = "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464";
    private const string OwnerRights = "S-1-3-4";
    private const string AuthenticatedUsers = "S-1-5-11";
    private const string User = "S-1-5-21-1-2-3-1001";
    private const string Other = "S-1-5-21-1-2-3-1002";

    private const string Root = @"C:\";
    private const string Parent = @"C:\build";
    private const string Out = @"C:\build\out";

    private readonly Dictionary<string, WindowsFolderSecurity> _folders = new()
    {
        [Root] = Folder(TrustedInstaller), [Parent] = Folder(Administrators), [Out] = Folder(User),
    };

    private string? _link;

    private static WindowsFolderSecurity Folder(string? owner, params WindowsGrant[] extra) => new(owner,
    [
        new(System, (int)FileSystemRights.FullControl), new(Administrators, (int)FileSystemRights.FullControl),
        new(User, (int)FileSystemRights.FullControl), new(OwnerRights, (int)FileSystemRights.FullControl),
        new(AuthenticatedUsers, (int)(FileSystemRights.ReadAndExecute | FileSystemRights.Synchronize)), .. extra,
    ]);

    private void Verify() => WindowsFolderChecks.VerifyPrivateFolder([Root, Parent, Out], User, path => _folders[path], path => path == _link, sid => sid);

    private void Refused(string why)
    {
        var e = Assert.Throws<IOException>(Verify);
        Assert.StartsWith($"'{Out}' isn't a folder only this user and administrators can change: {why}", e.Message);
    }

    [Fact]
    public void AFolderOnlyTheUserAndAdministratorsCanChange_Passes() => Verify();

    [Theory]
    [InlineData(0x2)]        // create files
    [InlineData(0x4)]        // create folders
    [InlineData(0x10)]       // write extended attributes
    [InlineData(0x40)]       // delete what is in it
    [InlineData(0x100)]      // write attributes: enough to make an empty folder a junction
    [InlineData(0x10000)]    // delete
    [InlineData(0x40000)]    // change permissions
    [InlineData(0x80000)]    // take ownership
    [InlineData(0x10000000)] // generic all
    [InlineData(0x40000000)] // generic write
    [InlineData(0x1301bf)]   // modify: what a folder made under a drive's root inherits
    public void TheFolder_GrantingAnyoneElseAWayToChangeIt_IsRefused(int rights)
    {
        _folders[Out] = Folder(User, new WindowsGrant(AuthenticatedUsers, rights));
        Refused($"'{Out}' grants ");
    }

    [Theory]
    [InlineData(0x40)]
    [InlineData(0x10000)]
    [InlineData(0x40000)]
    [InlineData(0x80000)]
    [InlineData(0x10000000)]
    public void AFolderAbove_GrantingAnyoneElseAWayToSwapWhatIsBelow_IsRefused(int rights)
    {
        _folders[Parent] = Folder(Administrators, new WindowsGrant(Other, rights));
        Refused($"'{Parent}' grants ");
    }

    [Fact]
    public void AFolderAbove_MayLetOthersCreateEntries()
    {
        _folders[Parent] = Folder(Administrators, new WindowsGrant(AuthenticatedUsers, 0x116));
        Verify();
    }

    [Fact]
    public void TheDriveRoot_MayGrantModify_ButNotDeletingWhatIsInIt()
    {
        _folders[Root] = Folder(System, new WindowsGrant(AuthenticatedUsers, (int)FileSystemRights.Modify));
        Verify();

        _folders[Root] = Folder(System, new WindowsGrant(AuthenticatedUsers, (int)FileSystemRights.DeleteSubdirectoriesAndFiles));
        Refused($"'{Root}' grants ");
    }

    [Fact]
    public void ADriveRoot_WrittenInto_IsHeldToTheFoldersRule()
    {
        _folders[Root] = Folder(System, new WindowsGrant(AuthenticatedUsers, (int)FileSystemRights.Modify));
        Assert.Throws<IOException>(() => WindowsFolderChecks.VerifyPrivateFolder([Root], User, path => _folders[path], _ => false, sid => sid));
    }

    [Theory]
    [InlineData(Other, Other)]
    [InlineData(null, "an unknown principal")]
    public void AnOwnerWhoIsNeitherTheUserNorAnAdministrator_IsRefused(string? owner, string described)
    {
        foreach (var folder in (string[])[Out, Parent, Root])
        {
            _folders[folder] = Folder(owner);
            Refused($"'{folder}' is owned by {described}, ");
        }
    }

    [Theory]
    [InlineData(Out)]
    [InlineData(Parent)]
    public void ALinkOnThePath_IsRefused(string link)
    {
        _link = link;
        Refused($"'{link}' is a symbolic link, junction or other reparse point");
    }

    [WindowsFact]
    public void RealFolders_PassWhenPrivate_AndAreRefusedOnceEveryoneMayModifyThem()
    {
        var parent = Directory.CreateTempSubdirectory("hkdfguard-wfc-").FullName;
        try
        {
            var folder = Directory.CreateDirectory(Path.Join(parent, "out")).FullName;
            SecureFileSystem.VerifyPrivateFolder(folder);

            using (var icacls = Process.Start(new ProcessStartInfo("icacls.exe", [parent, "/grant", "*S-1-1-0:M"]) { RedirectStandardOutput = true })!)
            {
                icacls.StandardOutput.ReadToEnd();
                icacls.WaitForExit();
                Assert.Equal(0, icacls.ExitCode);
            }

            Assert.Contains("(S-1-1-0)", Assert.Throws<IOException>(() => SecureFileSystem.VerifyPrivateFolder(parent)).Message);
            Assert.Contains($"'{parent}' grants", Assert.Throws<IOException>(() => SecureFileSystem.VerifyPrivateFolder(folder)).Message);
        }
        finally
        {
            Directory.Delete(parent, recursive: true);
        }
    }
}
