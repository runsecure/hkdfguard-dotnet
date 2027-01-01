using System.Diagnostics;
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
    private const string CreatorOwner = "S-1-3-0";
    private const string CreatorGroup = "S-1-3-1";
    private const string AuthenticatedUsers = "S-1-5-11";
    private const string User = "S-1-5-21-1-2-3-1001";
    private const string Other = "S-1-5-21-1-2-3-1002";

    private const int FullControl = 0x1f01ff;
    private const int Modify = 0x1301bf;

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
        new(System, FullControl), new(Administrators, FullControl),
        new(User, FullControl), new(OwnerRights, FullControl),
        new(AuthenticatedUsers, 0x1200a9), .. extra,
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
    [InlineData(0x2)]
    [InlineData(0x100)]
    [InlineData(0x10000)]
    [InlineData(0x40000)]
    [InlineData(0x10000000)]
    [InlineData(0x40000000)]
    [InlineData(Modify)]
    public void TheFolder_GrantingAnyoneElseAWayToChangeWhatIsCreatedInIt_IsRefused(int rights)
    {
        foreach (var sid in (string[])[AuthenticatedUsers, CreatorGroup])
        {
            _folders[Out] = Folder(User, new WindowsGrant(sid, rights, InheritOnly: true));
            Refused($"'{Out}' grants ");
            Assert.Contains($" to {sid}, on what is created in it. ", Assert.Throws<IOException>(Verify).Message);
        }
    }

    [Fact]
    public void TheFolder_MayPassOnFullControlToTheTrusted_AndReadToAnyone()
    {
        _folders[Out] = Folder(User, [.. ((string[])[System, Administrators, User, OwnerRights, CreatorOwner])
            .Select(sid => new WindowsGrant(sid, FullControl, InheritOnly: true)), new WindowsGrant(AuthenticatedUsers, 0x1200a9, InheritOnly: true)]);
        Verify();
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
    public void AFolderAbove_MayLetOthersCreateEntries_AndPassOnWhatDoesNotApplyToIt()
    {
        _folders[Parent] = Folder(Administrators, new WindowsGrant(AuthenticatedUsers, 0x116), new WindowsGrant(AuthenticatedUsers, Modify, InheritOnly: true));
        Verify();
    }

    [Fact]
    public void TheDriveRoot_MayGrantModify_ButNotDeletingWhatIsInIt()
    {
        _folders[Root] = Folder(System, new WindowsGrant(AuthenticatedUsers, Modify));
        Verify();

        _folders[Root] = Folder(System, new WindowsGrant(AuthenticatedUsers, 0x40));
        Refused($"'{Root}' grants ");
    }

    [Fact]
    public void ADriveRoot_WrittenInto_IsHeldToTheFoldersRule()
    {
        _folders[Root] = Folder(System, new WindowsGrant(AuthenticatedUsers, Modify));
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

            Icacls(folder, "/grant", "*S-1-3-0:(OI)(CI)(IO)F");
            SecureFileSystem.VerifyPrivateFolder(folder);

            // Nothing on the folder itself, but every file written there would be Everyone's to change.
            Icacls(folder, "/grant", "*S-1-1-0:(OI)(IO)M");
            Assert.Contains("(S-1-1-0), on what is created in it", Assert.Throws<IOException>(() => SecureFileSystem.VerifyPrivateFolder(folder)).Message);
            Icacls(folder, "/remove", "*S-1-1-0");
            SecureFileSystem.VerifyPrivateFolder(folder);

            Icacls(parent, "/grant", "*S-1-1-0:M");
            Assert.Contains("(S-1-1-0)", Assert.Throws<IOException>(() => SecureFileSystem.VerifyPrivateFolder(parent)).Message);
            Assert.Contains($"'{parent}' grants", Assert.Throws<IOException>(() => SecureFileSystem.VerifyPrivateFolder(folder)).Message);
        }
        finally
        {
            Directory.Delete(parent, recursive: true);
        }
    }

    private static void Icacls(params string[] arguments)
    {
        using var icacls = Process.Start(new ProcessStartInfo("icacls.exe", arguments) { RedirectStandardOutput = true })!;
        icacls.StandardOutput.ReadToEnd();
        icacls.WaitForExit();
        Assert.Equal(0, icacls.ExitCode);
    }

    [Fact]
    public void AFolderToCreateIn_MayLetOthersCreateEntries_ButNotSwapThem()
    {
        void VerifyParent() => WindowsFolderChecks.VerifyPrivateFolder([Root, Parent], User, path => _folders[path], path => path == _link, sid => sid, isParent: true);

        _folders[Parent] = Folder(User, new WindowsGrant(AuthenticatedUsers, 0x2 | 0x4));
        VerifyParent();
        _folders[Parent] = Folder(User, new WindowsGrant(AuthenticatedUsers, 0x40));
        Assert.Throws<IOException>(VerifyParent);
        _folders[Parent] = Folder(User);
        _link = Parent;
        Assert.Throws<IOException>(VerifyParent);
    }
}
