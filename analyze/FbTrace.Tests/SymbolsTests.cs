// Symbols.Identity carries the promise that a foobar2000 image is looked up only when a local PDB
// is its own build's - so it never reaches Microsoft's server. Tested on a PDB made here (every
// field known) and, when this machine has them, on foobar2000's real PDB against its real binary.
using System.Diagnostics;
using System.Reflection.PortableExecutable;
using System.Text;
using System.Text.RegularExpressions;

public class SymbolsTests
{
    const int Block = 512;

    // The smallest MSF 7.0 a reader needs: superblock, block map, directory (4 streams), the info
    // stream (version, signature, age, GUID) and the DBI stream's header (signature, version, age).
    static byte[] Msf(Guid guid, int infoAge, int dbiAge)
    {
        var file = new byte[7 * Block];
        void Put(int at, int value) => BitConverter.GetBytes(value).CopyTo(file, at);
        Encoding.ASCII.GetBytes("Microsoft C/C++ MSF 7.00\r\n\x1a" + "DS\0\0\0").CopyTo(file, 0);
        Put(32, Block);
        Put(36, 1);           // free block map
        Put(40, 7);           // blocks
        Put(44, 4 + 4 * 4 + 2 * 4);  // directory bytes: count, 4 sizes, 2 block numbers
        Put(52, 3);           // the block map is block 3
        Put(3 * Block, 4);    // the directory is in block 4
        var directory = 4 * Block;
        foreach (var value in new[] { 4, 0, 28, 0, 12, 5, 6 }) { Put(directory, value); directory += 4; }
        Put(5 * Block, 20000404);
        Put(5 * Block + 4, 0x5f3a1c2b);
        Put(5 * Block + 8, infoAge);
        guid.ToByteArray().CopyTo(file, 5 * Block + 12);
        Put(6 * Block, -1);
        Put(6 * Block + 4, 19990903);
        Put(6 * Block + 8, dbiAge);
        return file;
    }

    [Fact]
    public void A_pdbs_identity_is_read_from_its_info_and_dbi_streams()
    {
        var guid = Guid.NewGuid();
        var path = Path.Combine(Path.GetTempPath(), $"fbtrace-test-{guid:N}.pdb");
        try
        {
            File.WriteAllBytes(path, Msf(guid, 7, 3));
            Assert.Equal((guid, 7, 3), Symbols.Identity(path));
        }
        finally { File.Delete(path); }
    }

    [Fact]
    public void What_is_not_an_msf_pdb_has_no_identity()
    {
        var path = Path.Combine(Path.GetTempPath(), $"fbtrace-test-{Guid.NewGuid():N}.pdb");
        try
        {
            File.WriteAllBytes(path, Encoding.ASCII.GetBytes("BSJB portable pdb, not MSF"));
            Assert.Null(Symbols.Identity(path));
            File.WriteAllBytes(path, Msf(Guid.NewGuid(), 1, 1)[..(2 * Block)]);  // cut short
            Assert.Null(Symbols.Identity(path));
        }
        finally { File.Delete(path); }
        Assert.Null(Symbols.Identity(path));  // gone
    }

    [Fact]
    public void Foobar2000s_published_pdb_matches_its_binary()
    {
        var local = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
        var exes = new[]
        {
            Path.Combine(local, "foo_out_chromecast-dev", "fb2k-helper", "foobar2000.exe"),
            Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "foobar2000", "foobar2000.exe"),
        }.Where(File.Exists).ToList();
        if (exes.Count == 0) Assert.Skip("no foobar2000.exe on this machine");
        var exe = exes[0];
        var version = Regex.Match(FileVersionInfo.GetVersionInfo(exe).ProductVersion ?? "", @"^\d+\.\d+(\.\d+)?").Value;
        var folder = Path.Combine(local, "foo_out_chromecast-dev", "symbols", "foobar2000", version, "x64");
        var pdb = Directory.Exists(folder) ? Directory.EnumerateFiles(folder, "foobar2000.pdb", SearchOption.AllDirectories).FirstOrDefault() : null;
        if (pdb == null) Assert.Skip($"foobar2000 {version}'s PDBs not fetched (FbTrace --fb2k-symbols {version} x64)");

        using var stream = File.OpenRead(exe);
        using var image = new PEReader(stream);
        var codeView = image.ReadDebugDirectory().First(e => e.Type == DebugDirectoryEntryType.CodeView);
        var wanted = image.ReadCodeViewDebugDirectoryData(codeView);
        var found = Symbols.Identity(pdb!);
        Assert.NotNull(found);
        Assert.Equal(wanted.Guid, found.Value.guid);
        Assert.True(found.Value.infoAge == wanted.Age || found.Value.dbiAge == wanted.Age,
                    $"age {wanted.Age} vs info {found.Value.infoAge}, DBI {found.Value.dbiAge}");
    }
}

public class MicrosoftsTests
{
    static readonly string Windows = Environment.GetFolderPath(Environment.SpecialFolder.Windows);

    [Theory]
    [InlineData("Microsoft Corporation", @"C:\anywhere\x.dll", true)]
    [InlineData("Intel Corporation", null, false)]
    [InlineData("Peter Pawlowski", null, false)]
    public void The_version_resource_names_the_maker(string maker, string? path, bool microsofts)
    {
        Assert.Equal(microsofts, Symbols.Microsofts(maker, path));
    }

    [Fact]
    public void Without_a_maker_windows_own_folder_decides_but_not_the_driver_store()
    {
        Assert.True(Symbols.Microsofts(null, Path.Combine(Windows, "System32", "ntdll.dll")));
        Assert.False(Symbols.Microsofts(null, Path.Combine(Windows, "System32", "DriverStore", "FileRepository", "x", "igd.dll")));
        Assert.False(Symbols.Microsofts(null, Windows + "Apps\fake.dll"));  // a folder only named like Windows
        Assert.False(Symbols.Microsofts(null, null));
    }

    [Fact]
    public void This_process_has_microsoft_modules_listed()
    {
        var writer = new StringWriter();
        var before = Console.Out;
        Console.SetOut(writer);
        try { Assert.Equal(0, Symbols.ListMicrosoftModules(Environment.ProcessId)); }
        finally { Console.SetOut(before); }
        Assert.Contains("ntdll.dll", writer.ToString(), StringComparison.OrdinalIgnoreCase);
    }
}
