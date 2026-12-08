// Function names for a trace's frames, from three places that never mix:
// - Microsoft's images: Microsoft's public symbol server - only images made by Microsoft that the
//   stacks pass through; never ours, foobar2000's or another vendor's (their names stay here).
// - foobar2000's: the PDBs its developer publishes (foobar2000.org/PDB/<version>/), fetched once
//   per version and architecture (--fb2k-symbols) into the cache. An image is looked up only if
//   a local PDB's identity (GUID and age, read from the PDB file itself) equals the one the trace
//   recorded for it - so it is found locally first and never falls through to Microsoft's server.
// - ours: llvm-symbolizer and the PDB beside each DLL (Symbolizer.cs).
// The cache (%LOCALAPPDATA%\foo_out_chromecast-dev\symbols) keeps transcoded symcaches and
// foobar2000's PDBs, under 2 GB, oldest out first; downloaded Microsoft PDBs go once transcoded.
using System.Text.RegularExpressions;
using Microsoft.Windows.EventTracing;
using Microsoft.Windows.EventTracing.Processes;
using Microsoft.Windows.EventTracing.Symbols;

static class Symbols
{
    public static readonly string CacheRoot = Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "foo_out_chromecast-dev", "symbols");
    static readonly string Downloads = Path.Combine(CacheRoot, "downloads");  // Microsoft's PDBs, until transcoded
    static readonly string SymCache = Path.Combine(CacheRoot, "symcache");
    static readonly string Foobar2000 = Path.Combine(CacheRoot, "foobar2000");  // <version>\<arch>\...
    const long CacheMost = 2L << 30;

    // Made by Microsoft: by the image's version resource, or (without one) by living in Windows and
    // not in the driver store (vendors' drivers live there).
    public static bool Microsofts(IImage image)
    {
        string? maker = null;
        try { maker = image.CompanyName; } catch (InvalidOperationException) { }
        return Microsofts(maker, image.Path);
    }

    internal static bool Microsofts(string? maker, string? path)
    {
        if (!string.IsNullOrEmpty(maker)) return maker.StartsWith("Microsoft", StringComparison.OrdinalIgnoreCase);
        var where = path ?? "";
        var windows = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
        return where.StartsWith(windows + Path.DirectorySeparatorChar, StringComparison.OrdinalIgnoreCase) &&
               !where.Contains(@"\DriverStore\", StringComparison.OrdinalIgnoreCase);
    }

    // --ms-modules <pid>: the modules a running process has loaded that Microsoft made (the ones whose
    // symbols may come from Microsoft), one path a line. Read-only: the process's module list and
    // each file's version resource.
    public static int ListMicrosoftModules(int pid)
    {
        System.Diagnostics.Process process;
        try { process = System.Diagnostics.Process.GetProcessById(pid); }
        catch (ArgumentException)
        {
            Console.Error.WriteLine($"no process {pid}");
            return 1;
        }
        using (process)
        {
            IEnumerable<string> paths;
            try
            {
                paths = process.Modules.Cast<System.Diagnostics.ProcessModule>().Select(m => m.FileName).ToList();
            }
            catch (Exception e) when (e is System.ComponentModel.Win32Exception or InvalidOperationException)
            {
                Console.Error.WriteLine($"cannot read process {pid}'s modules: {e.Message}");
                return 1;
            }
            foreach (var path in paths.Where(p => Microsofts(System.Diagnostics.FileVersionInfo.GetVersionInfo(p).CompanyName, p)))
                Console.WriteLine(path);
        }
        return 0;
    }

    // A PDB file's own identity: the GUID and age of its info stream, and the age of its DBI stream
    // (a linker writes the DBI's into the image; either may be the one a loader compares).
    public static (Guid guid, int infoAge, int dbiAge)? Identity(string pdb)
    {
        try
        {
            using var file = File.OpenRead(pdb);
            using var reader = new BinaryReader(file);
            var magic = reader.ReadBytes(32);
            if (!System.Text.Encoding.ASCII.GetString(magic).StartsWith("Microsoft C/C++ MSF 7.00", StringComparison.Ordinal)) return null;
            var blockSize = reader.ReadInt32();
            reader.ReadInt32();  // free block map
            reader.ReadInt32();  // blocks
            var directoryBytes = reader.ReadInt32();
            reader.ReadInt32();
            var blockMap = reader.ReadInt32();
            // The directory's blocks, then the directory: stream count, sizes, each stream's blocks.
            var directoryBlocks = (directoryBytes + blockSize - 1) / blockSize;
            file.Position = (long)blockMap * blockSize;
            var blocks = Enumerable.Range(0, directoryBlocks).Select(_ => reader.ReadInt32()).ToArray();
            var directory = new MemoryStream();
            foreach (var block in blocks)
            {
                file.Position = (long)block * blockSize;
                directory.Write(reader.ReadBytes(blockSize));
            }
            directory.Position = 0;
            using var entries = new BinaryReader(directory);
            var streams = entries.ReadInt32();
            var sizes = Enumerable.Range(0, streams).Select(_ => entries.ReadInt32()).ToArray();
            var firstBlock = new int[streams];
            for (var s = 0; s < streams; ++s)
            {
                var count = sizes[s] <= 0 ? 0 : (sizes[s] + blockSize - 1) / blockSize;
                for (var b = 0; b < count; ++b)
                {
                    var block = entries.ReadInt32();
                    if (b == 0) firstBlock[s] = block;
                }
            }
            if (streams < 4 || sizes[1] < 28 || sizes[3] < 12) return null;
            file.Position = (long)firstBlock[1] * blockSize + 8;  // info: version, signature, age, GUID
            var infoAge = reader.ReadInt32();
            var guid = new Guid(reader.ReadBytes(16));
            file.Position = (long)firstBlock[3] * blockSize + 8;  // DBI: signature, version, age
            var dbiAge = reader.ReadInt32();
            return (guid, infoAge, dbiAge);
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException or EndOfStreamException or ArgumentException)
        {
            return null;
        }
    }

    // foobar2000's PDBs fetched for this version, by file name: (path, identity).
    static Dictionary<string, List<(string path, Guid guid, int infoAge, int dbiAge)>> Fb2kPdbs(string version)
    {
        var found = new Dictionary<string, List<(string, Guid, int, int)>>(StringComparer.OrdinalIgnoreCase);
        var folder = Path.Combine(Foobar2000, version);
        if (!Directory.Exists(folder)) return found;
        foreach (var pdb in Directory.EnumerateFiles(folder, "*.pdb", SearchOption.AllDirectories))
        {
            if (Identity(pdb) is not { } id) continue;
            var name = Path.GetFileName(pdb);
            if (!found.TryGetValue(name, out var list)) found[name] = list = new();
            list.Add((pdb, id.guid, id.infoAge, id.dbiAge));
        }
        return found;
    }

    // "2.26.3.0" -> "2.26.3" (foobar2000.org's folders); null when the version is not known.
    static string? Fb2kVersion(IProcess? process)
    {
        var exe = process?.Images.FirstOrDefault(i => string.Equals(i.FileName, "foobar2000.exe", StringComparison.OrdinalIgnoreCase));
        string? version = null;
        try { version = exe?.ProductVersion ?? exe?.FileVersion; } catch (InvalidOperationException) { }
        var match = version != null ? Regex.Match(version, @"^\d+\.\d+(\.\d+)?") : null;
        if (match is not { Success: true }) return null;
        var parts = match.Value.Split('.');
        return parts.Length == 3 && parts[2] == "0" ? $"{parts[0]}.{parts[1]}" : match.Value;
    }

    // Loads names for the frames of `process`'s stacks: Microsoft's images from Microsoft's server,
    // foobar2000's from its fetched PDBs (identity matched first). Says what it did; false when the
    // trace carries no images' identities (recorded without them: only our frames get names).
    public static async Task<bool> LoadAsync(ISymbolDataSource symbols, IReadOnlyList<IProcess> processes, IProcess? process,
                                             IEnumerable<IStackSnapshot?> stacks, bool microsoft)
    {
        var used = stacks.Where(s => s != null).SelectMany(s => s!.Frames).Select(f => f.Image).Where(i => i != null)
            .Select(i => i!.FileName).Where(n => !string.IsNullOrEmpty(n)).ToHashSet(StringComparer.OrdinalIgnoreCase);
        var images = processes.SelectMany(p => p.Images).Where(i => !string.IsNullOrEmpty(i.FileName)).ToList();
        var notMicrosofts = images.Where(i => !Microsofts(i)).Select(i => i.FileName).ToHashSet(StringComparer.OrdinalIgnoreCase);
        var wanted = microsoft
            ? used.Where(n => !notMicrosofts.Contains(n)).ToHashSet(StringComparer.OrdinalIgnoreCase)
            : new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var microsofts = wanted.Count;

        // foobar2000's: each of this process's images whose PDB identity a fetched PDB has.
        var version = Fb2kVersion(process);
        var fb2k = version != null ? Fb2kPdbs(version) : new();
        var folders = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var fb2kNamed = new List<string>();
        var fb2kMissing = new List<string>();
        foreach (var image in process?.Images ?? Enumerable.Empty<IImage>())
        {
            IPdb? pdb = null;
            try { pdb = image.Pdb; } catch (InvalidOperationException) { }
            if (pdb == null || Microsofts(image) || !used.Contains(image.FileName)) continue;
            var name = Path.GetFileName(pdb.Path ?? "");
            if (name.Length == 0 || !fb2k.TryGetValue(name, out var candidates)) continue;
            var match = candidates.FirstOrDefault(c => c.guid == pdb.Id && (c.infoAge == pdb.Age || c.dbiAge == pdb.Age));
            if (match.path == null)
            {
                fb2kMissing.Add(image.FileName);  // that name, another build: left out
                continue;
            }
            wanted.Add(image.FileName);
            folders.Add(Path.GetDirectoryName(match.path)!);
            fb2kNamed.Add(image.FileName);
        }
        var others = images.Select(i => i.FileName).Where(n => !wanted.Contains(n)).Distinct(StringComparer.OrdinalIgnoreCase).ToArray();
        if (wanted.Count == 0)
        {
            Console.WriteLine("(names: none looked up - only our frames named)");
            return false;
        }
        try
        {
            Directory.CreateDirectory(SymCache);
            var server = microsoft ? new[] { $"srv*{Downloads}*https://msdl.microsoft.com/download/symbols" } : Array.Empty<string>();
            var path = string.Join(";", folders.Concat(server));
            await symbols.LoadSymbolsAsync(new SymCachePath(SymCache), new RawSymbolPath(path), new Progress<SymbolLoadingProgress>(_ => { }),
                                           process != null ? new[] { process.ImageName } : null, others);
        }
        catch (InvalidOperationException)
        {
            Console.WriteLine("(no symbol data in this trace - recorded without the images' identities: only our frames named)");
            return false;
        }
        var unloaded = fb2kNamed.Where(n => process!.Images.Any(i => i.FileName == n && i.Pdb is { IsLoaded: false })).ToList();
        Console.WriteLine($"(names: {(microsoft ? $"{microsofts} Microsoft images from Microsoft's server" : "Microsoft's server not asked")}; " +
                          (version == null ? "foobar2000's version not known" :
                           fb2k.Count == 0 ? $"foobar2000 {version}'s PDBs not fetched (FbTrace --fb2k-symbols {version} x64|x86|arm64ec)" :
                           $"{fb2kNamed.Count - unloaded.Count} of foobar2000 {version}'s images from its PDBs" +
                           (fb2kMissing.Count > 0 ? $"; another build's PDB for {string.Join(", ", fb2kMissing)}" : "") +
                           (unloaded.Count > 0 ? $"; matched but not loaded: {string.Join(", ", unloaded)}" : "")) + ")");
        Finish();
        return true;
    }

    // Microsoft's PDBs were transcoded: only the symcache is kept, and the cache under its cap.
    static void Finish()
    {
        if (Directory.Exists(Downloads))
        {
            try { Directory.Delete(Downloads, true); } catch (IOException) { } catch (UnauthorizedAccessException) { }
        }
        if (!Directory.Exists(CacheRoot)) return;
        var files = new DirectoryInfo(CacheRoot).EnumerateFiles("*", SearchOption.AllDirectories)
            .OrderBy(f => f.LastAccessTimeUtc > f.LastWriteTimeUtc ? f.LastAccessTimeUtc : f.LastWriteTimeUtc).ToList();
        var total = files.Sum(f => f.Length);
        foreach (var file in files)
        {
            if (total <= CacheMost) break;
            var size = file.Length;
            try { file.Delete(); total -= size; } catch (IOException) { } catch (UnauthorizedAccessException) { }
        }
        Console.WriteLine($"(symbol cache: {total / 1048576.0:F0} MB of {CacheMost >> 20})");
    }

    // --fb2k-symbols <version> <x64|x86|arm64ec>: foobar2000's published PDBs for that version, from
    // foobar2000.org into the cache (unpacked with Windows' own tar; the archive deleted after).
    public static async Task<int> FetchFb2kAsync(string version, string arch)
    {
        if (!Regex.IsMatch(version, @"^\d+\.\d+(\.\d+)?$"))
        {
            Console.Error.WriteLine($"not a foobar2000 version: {version}");
            return 2;
        }
        var label = arch.ToLowerInvariant() switch { "x64" => "x64-", "arm64ec" => "arm64ec-", "x86" => "", _ => null };
        if (label == null)
        {
            Console.Error.WriteLine($"architecture: x64, x86 or arm64ec, not {arch}");
            return 2;
        }
        using var http = new HttpClient { Timeout = TimeSpan.FromMinutes(5) };
        var index = $"https://www.foobar2000.org/PDB/{version}/";
        string listing;
        try { listing = await http.GetStringAsync(index); }
        catch (HttpRequestException e)
        {
            Console.Error.WriteLine($"{index}: {e.Message}");
            return 1;
        }
        // PDB-x64-<date>.7z, PDB-ARM64EC-<date>.7z, and the unlabeled PDB-<date>.7z (x86).
        var archive = Regex.Matches(listing, @"href=""(PDB-[^""]+\.7z)""").Select(m => m.Groups[1].Value)
            .FirstOrDefault(n => Regex.IsMatch(n, $@"^PDB-{Regex.Escape(label)}\d{{4}}-\d{{2}}-\d{{2}}\.7z$", RegexOptions.IgnoreCase));
        if (archive == null)
        {
            Console.Error.WriteLine($"no {arch} PDB archive at {index}");
            return 1;
        }
        var target = Path.Combine(Foobar2000, version, arch.ToLowerInvariant());
        Directory.CreateDirectory(target);
        var file = Path.Combine(target, archive);
        await using (var stream = await http.GetStreamAsync(index + archive))
        await using (var output = File.Create(file))
        {
            await stream.CopyToAsync(output);
        }
        var tar = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.System), "tar.exe");
        var start = new System.Diagnostics.ProcessStartInfo(tar) { UseShellExecute = false, CreateNoWindow = true };
        foreach (var argument in new[] { "-xf", file, "-C", target }) start.ArgumentList.Add(argument);
        using (var unpack = System.Diagnostics.Process.Start(start)!)
        {
            await unpack.WaitForExitAsync();
            if (unpack.ExitCode != 0)
            {
                Console.Error.WriteLine($"tar could not unpack {file} (exit {unpack.ExitCode})");
                return 1;
            }
        }
        File.Delete(file);
        var pdbs = Directory.EnumerateFiles(target, "*.pdb", SearchOption.AllDirectories).ToList();
        Console.WriteLine($"foobar2000 {version} {arch}: {pdbs.Count} PDBs, {pdbs.Sum(p => new FileInfo(p).Length) / 1048576.0:F0} MB in {target}");
        foreach (var pdb in pdbs.OrderBy(p => p, StringComparer.OrdinalIgnoreCase)) Console.WriteLine($"  {Path.GetRelativePath(target, pdb)}");
        return 0;
    }
}
