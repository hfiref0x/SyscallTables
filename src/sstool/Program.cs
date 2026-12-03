/*******************************************************************************
*
*  (C) COPYRIGHT AUTHORS, 2025 - 2026
*
*  TITLE:       PROGRAM.CS
*
*  VERSION:     1.01
*
*  DATE:        02 Dec 2026
*
*  SSTOOL entrypoint - fetch binaries from MS servers, turn them into syscall tables
* 
* THIS CODE AND INFORMATION IS PROVIDED "AS IS" WITHOUT WARRANTY OF
* ANY KIND, EITHER EXPRESSED OR IMPLIED, INCLUDING BUT NOT LIMITED
* TO THE IMPLIED WARRANTIES OF MERCHANTABILITY AND/OR FITNESS FOR A
* PARTICULAR PURPOSE.
*
*******************************************************************************/
using System.Buffers.Binary;
using System.Diagnostics;
using System.Globalization;
using System.IO.Compression;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;

internal static class Program
{
    /// <summary>Runs the requested command.</summary>
    /// <param name="args">Command-line arguments.</param>
    private static async Task<int> Main(string[] args)
    {
        if (args.Length == 0 || args[0] is "-h" or "--help" or "/?")
            return Usage();

        try
        {
            Options options = Options.Parse(args[1..]);

            switch (args[0])
            {
                case "fetch":
                    return await new Fetcher().RunAsync(options);
                case "build":
                    return await new TableBuilder().RunAsync(options);
                default:
                    return Usage();
            }
        }
        catch (Exception e)
        {
            Console.Error.WriteLine("error: " + e.Message);
            return 2;
        }
    }

    /// <summary>Prints command usage.</summary>
    private static int Usage()
    {
        Console.Error.WriteLine("usage: sstool fetch --winver <ids...> [--arch x64 arm64] [--kinds ntos win32k ium] [--bin-dir dir]");
        Console.Error.WriteLine("                    [--insider] [--index-url <template...>] [--symbol-url <template>]");
        Console.Error.WriteLine("       sstool fetch --list [--insider] [--arch x64 arm64] [--kinds ntos]");
        Console.Error.WriteLine("       --insider uses Insider update build IDs (e.g. 26220.8575) for --winver.");
        Console.Error.WriteLine("       Insider update IDs may differ from the binary version used in output paths.");
        Console.Error.WriteLine("       --index-url overrides the selected index; {file} and {bucket} are supported.");
        Console.Error.WriteLine("       sstool build --scg <scg64.exe> --tables-dir <dir> [--bin-dir dir] [--arch-filter x64|arm64]");
        Console.Error.WriteLine("                    [--sstc \"<command>\" ...] [--sstc-always] [--allow-shrink] [--dry-run] [--report file]");
        return 1;
    }
}

internal static class Catalog
{
    public const string SymbolUrl = "https://msdl.microsoft.com/download/symbols/{file}/{key}/{file}";
    public const string X64Index = "https://winbindex.m417z.com/data/by_filename_compressed/{file}.json.gz";

    // ARM64 data (m417z/winbindex-data-arm64); --index-url overrides this.
    public const string Arm64Index = "https://m417z.github.io/winbindex-data-arm64/by_filename_compressed/{file}.json.gz";
    public const string InsiderIndex = "https://m417z.com/winbindex-data-insider/by_filename_compressed/{bucket}/{file}.json.gz";

    public static readonly Dictionary<string, ushort> Machines = new()
    {
        ["x64"] = 0x8664,
        ["arm64"] = 0xAA64
    };

    public static readonly Dictionary<string, string> Kinds = new()
    {
        ["ntos"] = "ntdll.dll",
        ["win32k"] = "win32u.dll",
        ["ium"] = "iumdll.dll"
    };
}

internal sealed class Options
{
    private static readonly Regex OptionName = new(@"^--[A-Za-z][A-Za-z0-9-]*$", RegexOptions.Compiled);
    private readonly Dictionary<string, List<string>> values = new(StringComparer.OrdinalIgnoreCase);

    /// <summary>Parses option names and their values.</summary>
    /// <param name="args">Arguments following the command.</param>
    public static Options Parse(string[] args)
    {
        Options options = new();
        string? key = null;

        foreach (string token in args)
        {
            // A bare "--name" is an option. A token with spaces such as "--html -v -d x" is a value.
            if (OptionName.IsMatch(token))
            {
                key = token[2..];
                if (!options.values.ContainsKey(key))
                    options.values[key] = new List<string>();
            }
            else if (key != null)
            {
                options.values[key].Add(token);
            }
            else
            {
                throw new ArgumentException($"unexpected argument: {token}");
            }
        }

        return options;
    }

    /// <summary>Rejects unknown options and invalid value counts.</summary>
    /// <param name="single">Options requiring exactly one value.</param>
    /// <param name="multiple">Options requiring one or more values.</param>
    /// <param name="flags">Options that take no values.</param>
    public void Validate(string[] single, string[] multiple, string[] flags)
    {
        foreach (KeyValuePair<string, List<string>> option in values)
        {
            string key = option.Key;
            int count = option.Value.Count;

            if (flags.Contains(key, StringComparer.OrdinalIgnoreCase))
            {
                if (count != 0)
                    throw new ArgumentException($"--{key} does not accept values");
            }
            else if (single.Contains(key, StringComparer.OrdinalIgnoreCase))
            {
                if (count != 1)
                    throw new ArgumentException($"--{key} requires exactly one value");
            }
            else if (multiple.Contains(key, StringComparer.OrdinalIgnoreCase))
            {
                if (count == 0)
                    throw new ArgumentException($"--{key} requires at least one value");
            }
            else
            {
                throw new ArgumentException($"unknown option --{key}");
            }
        }
    }

    /// <summary>Checks whether an option was supplied.</summary>
    /// <param name="key">Option name without dashes.</param>
    public bool Has(string key) => values.ContainsKey(key);

    /// <summary>Gets a single option value.</summary>
    /// <param name="key">Option name without dashes.</param>
    /// <param name="defaultValue">Value used when the option is absent.</param>
    public string? One(string key, string? defaultValue = null)
    {
        return values.TryGetValue(key, out List<string>? result) ? result[0] : defaultValue;
    }

    /// <summary>Gets all values of an option.</summary>
    /// <param name="key">Option name without dashes.</param>
    /// <param name="defaultValues">Values used when the option is absent.</param>
    public string[] Many(string key, params string[] defaultValues)
    {
        return values.TryGetValue(key, out List<string>? result) ? result.ToArray() : defaultValues;
    }
}

internal sealed class Fetcher
{
    /// <summary>Lists available versions or fetches binaries.</summary>
    /// <param name="options">Validated command options.</param>
    public async Task<int> RunAsync(Options options)
    {
        options.Validate(
            ["bin-dir", "symbol-url"],
            ["winver", "arch", "kinds", "index-url"],
            ["list", "insider"]);

        bool list = options.Has("list");
        bool insider = options.Has("insider");
        string[] versions = options.Many("winver");
        if (!list && versions.Length == 0)
            throw new ArgumentException("--winver is required (see: sstool fetch --list)");

        string[] architectures = options.Many("arch", "x64").Distinct().ToArray();
        string[] kinds = options.Many("kinds", list ? ["ntos"] : ["ntos", "win32k", "ium"]).Distinct().ToArray();
        ValidateSelections(architectures, kinds);

        string binDir = options.One("bin-dir", "binaries")!;
        string[] indexOverrides = options.Many("index-url");
        string symbolUrl = options.One("symbol-url", Catalog.SymbolUrl)!;
        int selected = 0;
        int downloaded = 0;
        int problems = 0;

        using HttpClient http = new() { Timeout = TimeSpan.FromMinutes(5) };
        http.DefaultRequestHeaders.UserAgent.ParseAdd("sstool/1.0");
        IndexClient indexes = new(http);

        foreach (string arch in architectures)
        {
            foreach (string kind in kinds)
            {
                string name = Catalog.Kinds[kind];
                using JsonDocument? index = await indexes.LoadAsync(name, arch, insider, indexOverrides);
                if (index == null)
                {
                    problems++;
                    continue;
                }

                if (list)
                {
                    if (!IndexClient.PrintIds(index.RootElement, name, arch, insider))
                        problems++;
                    continue;
                }

                List<Candidate> candidates = IndexClient.Discover(index.RootElement, arch, versions, insider);
                foreach (string version in versions.Distinct())
                {
                    if (!candidates.Any(candidate => candidate.Versions.Contains(version)))
                    {
                        Console.Error.WriteLine($"warn: no downloadable files for '{version}' / {arch} / {kind} (see --list)");
                        problems++;
                    }
                }

                FetchResult result = await FetchBuildsAsync(http, candidates, name, arch, binDir, symbolUrl);
                selected += result.Selected;
                downloaded += result.Downloaded;
                problems += result.Problems;
            }
        }

        if (!list)
            Console.WriteLine($"{selected} files ready ({downloaded} downloaded), {problems} problems");

        return problems > 0 ? 1 : 0;
    }

    /// <summary>Validates architecture and table-kind selections.</summary>
    /// <param name="architectures">Requested architectures.</param>
    /// <param name="kinds">Requested table kinds.</param>
    private static void ValidateSelections(string[] architectures, string[] kinds)
    {
        foreach (string arch in architectures)
        {
            if (!Catalog.Machines.ContainsKey(arch))
                throw new ArgumentException($"unknown arch {arch}");
        }

        foreach (string kind in kinds)
        {
            if (!Catalog.Kinds.ContainsKey(kind))
                throw new ArgumentException($"unknown kind {kind}");
        }
    }

    /// <summary>Fetches the best usable candidate for each build.</summary>
    /// <param name="http">HTTP client.</param>
    /// <param name="candidates">Candidates from the index.</param>
    /// <param name="name">Binary file name.</param>
    /// <param name="arch">Requested architecture.</param>
    /// <param name="binDir">Binary output directory.</param>
    /// <param name="symbolUrl">Symbol server URL template.</param>
    private static async Task<FetchResult> FetchBuildsAsync(
        HttpClient http, List<Candidate> candidates, string name, string arch, string binDir, string symbolUrl)
    {
        int selected = 0;
        int downloaded = 0;
        int problems = 0;

        // Deduplicate candidates within each build and UBR, then try the highest UBR first.
        foreach (IGrouping<int, Candidate> build in candidates.GroupBy(c => c.Build).OrderBy(g => g.Key))
        {
            bool found = false;
            HashSet<(int Ubr, uint Stamp, uint Size)> tried = new();

            foreach (Candidate candidate in build.OrderByDescending(c => c.Ubr))
            {
                if (!tried.Add((candidate.Ubr, candidate.Stamp, candidate.Size)))
                    continue;

                string destination = Path.Combine(binDir, arch, $"{candidate.Build}.{candidate.Ubr}", name);
                try
                {
                    bool fresh = await EnsureBinaryAsync(http, candidate, name, destination, symbolUrl);
                    if (fresh)
                        downloaded++;

                    Console.WriteLine($"{(fresh ? "fetched" : "using  ")} {arch}\\{candidate.Build}.{candidate.Ubr}\\{name}   ({string.Join(" ", candidate.Versions.OrderBy(v => v))})");
                    selected++;
                    found = true;
                    break;
                }
                catch (Exception e) when (e is HttpRequestException or InvalidDataException or IOException or TaskCanceledException)
                {
                    Console.Error.WriteLine($"warn: unusable {arch} {candidate.Build}.{candidate.Ubr} {name}: {e.Message}; trying the next candidate");
                }
            }

            if (!found)
            {
                problems++;
                Console.Error.WriteLine($"warn: no usable {name} for {arch} build {build.Key}");
            }
        }

        return new FetchResult(selected, downloaded, problems);
    }

    /// <summary>Uses a matching cached binary or downloads and verifies it.</summary>
    /// <param name="http">HTTP client.</param>
    /// <param name="candidate">Expected PE identity.</param>
    /// <param name="name">Binary file name.</param>
    /// <param name="destination">Binary output path.</param>
    /// <param name="symbolUrl">Symbol server URL template.</param>
    private static async Task<bool> EnsureBinaryAsync(
        HttpClient http, Candidate candidate, string name, string destination, string symbolUrl)
    {
        // An existing file is used only if it is the one the key describes.
        if (File.Exists(destination))
        {
            using FileStream existing = File.OpenRead(destination);
            try
            {
                if (PeInspector.Matches(PeInspector.Read(existing), candidate))
                    return false;
                Console.Error.WriteLine($"warn: cached PE identity does not match: {destination}");
            }
            catch (InvalidDataException)
            {
                Console.Error.WriteLine($"warn: invalid cached PE file: {destination}");
            }
        }

        string key = $"{candidate.Stamp:X8}{candidate.Size:X}";
        string url = symbolUrl.Replace("{file}", name).Replace("{key}", key);
        byte[] data = await HttpDownloads.GetBytesAsync(http, url);
        using MemoryStream stream = new(data, writable: false);
        PeHeader header = PeInspector.Read(stream);

        if (!PeInspector.Matches(header, candidate))
            throw new InvalidDataException($"PE identity {header.Machine:X4}/{header.Stamp:X8}/{header.Size:X} does not match {candidate.Machine:X4}/{candidate.Stamp:X8}/{candidate.Size:X}");

        AtomicFile.WriteBytes(destination, data);
        return true;
    }
}

internal sealed class IndexClient(HttpClient http)
{
    private readonly HashSet<string> reportedArchitectures = new();

    /// <summary>Loads the first usable compressed index.</summary>
    /// <param name="name">Binary file name.</param>
    /// <param name="arch">Requested architecture.</param>
    /// <param name="insider">Whether to use the Insider index.</param>
    /// <param name="overrides">Optional index URL templates.</param>
    public async Task<JsonDocument?> LoadAsync(string name, string arch, bool insider, string[] overrides)
    {
        string[] templates = overrides;
        if (templates.Length == 0)
        {
            if (insider)
                templates = [Catalog.InsiderIndex];
            else if (arch == "arm64")
                templates = [Catalog.Arm64Index];
            else
                templates = [Catalog.X64Index];
        }

        foreach (string template in templates)
        {
            string url = template.Replace("{file}", name).Replace("{bucket}", Bucket(name));
            try
            {
                byte[] compressed = await HttpDownloads.GetBytesAsync(http, url);
                using MemoryStream input = new(compressed);
                using GZipStream gzip = new(input, CompressionMode.Decompress);
                JsonDocument document = await JsonDocument.ParseAsync(gzip);
                if (reportedArchitectures.Add(arch))
                    Console.WriteLine($"index {arch}: {url}");
                return document;
            }
            catch (Exception e) when (e is HttpRequestException or InvalidDataException or JsonException or IOException or TaskCanceledException)
            {
                Console.Error.WriteLine($"warn: index {url}: {e.Message}");
            }
        }

        Console.Error.WriteLine($"warn: no {arch} index found for {name}");
        if (!insider && arch == "arm64" && overrides.Length == 0)
            Console.Error.WriteLine("      ARM64 data is published separately; use --index-url if its location has moved.");
        return null;
    }

    /// <summary>Finds downloadable candidates for the requested versions.</summary>
    /// <param name="root">Index JSON root.</param>
    /// <param name="arch">Requested architecture.</param>
    /// <param name="versions">Requested Windows version IDs.</param>
    /// <param name="insider">Whether the index contains Insider builds.</param>
    public static List<Candidate> Discover(JsonElement root, string arch, string[] versions, bool insider)
    {
        List<Candidate> result = new();
        ushort machine = Catalog.Machines[arch];

        foreach (JsonProperty property in root.EnumerateObject())
        {
            if (!property.Value.TryGetProperty("fileInfo", out JsonElement info) ||
                !property.Value.TryGetProperty("windowsVersions", out JsonElement windowsVersions))
                continue;

            if (!TryReadCandidateInfo(info, windowsVersions, machine, insider, out int build, out int ubr, out uint stamp, out uint size))
                continue;

            string[] hits = GetVersionIds(windowsVersions, insider)
                .Where(version => versions.Contains(version))
                .Distinct()
                .ToArray();
            if (hits.Length > 0)
                result.Add(new Candidate(build, ubr, machine, stamp, size, hits));
        }

        return result;
    }

    /// <summary>Prints version IDs and downloadable file counts.</summary>
    /// <param name="root">Index JSON root.</param>
    /// <param name="name">Binary file name.</param>
    /// <param name="arch">Requested architecture.</param>
    /// <param name="insider">Whether the index contains Insider builds.</param>
    public static bool PrintIds(JsonElement root, string name, string arch, bool insider)
    {
        SortedDictionary<string, (int All, int Downloadable)> counts = new(StringComparer.OrdinalIgnoreCase);
        ushort machine = Catalog.Machines[arch];

        foreach (JsonProperty property in root.EnumerateObject())
        {
            if (!property.Value.TryGetProperty("fileInfo", out JsonElement info) ||
                !property.Value.TryGetProperty("windowsVersions", out JsonElement versions) ||
                !info.TryGetProperty("machineType", out JsonElement mt) ||
                mt.ValueKind != JsonValueKind.Number || !mt.TryGetInt32(out int actualMachine) || actualMachine != machine)
                continue;

            bool downloadable = TryReadCandidateInfo(info, versions, machine, insider, out _, out _, out _, out _);
            foreach (string version in GetVersionIds(versions, insider).Distinct())
            {
                counts.TryGetValue(version, out var count);
                counts[version] = (count.All + 1, count.Downloadable + (downloadable ? 1 : 0));
            }
        }

        Console.WriteLine($"{arch}, index of {name}:");
        Console.WriteLine($"  {"id",-14} {"files",6} {"downloadable",13}");
        foreach (var item in counts)
            Console.WriteLine($"  {item.Key,-14} {item.Value.All,6} {item.Value.Downloadable,13}");

        if (counts.Count == 0)
            Console.Error.WriteLine($"  no {arch} files in this index");
        return counts.Count > 0;
    }

    /// <summary>Reads fields required to identify a downloadable binary.</summary>
    /// <param name="info">File information from the index.</param>
    /// <param name="windowsVersions">Version metadata from the index.</param>
    /// <param name="machine">Expected PE machine type.</param>
    /// <param name="insider">Whether assembly versions may be used.</param>
    /// <param name="build">Parsed build number.</param>
    /// <param name="ubr">Parsed update build revision.</param>
    /// <param name="stamp">PE timestamp.</param>
    /// <param name="size">PE image size.</param>
    private static bool TryReadCandidateInfo(
        JsonElement info, JsonElement windowsVersions, ushort machine, bool insider,
        out int build, out int ubr, out uint stamp, out uint size)
    {
        build = 0;
        ubr = 0;
        stamp = 0;
        size = 0;

        if (!info.TryGetProperty("machineType", out JsonElement mt) ||
            mt.ValueKind != JsonValueKind.Number || !mt.TryGetInt32(out int actualMachine) || actualMachine != machine ||
            !info.TryGetProperty("timestamp", out JsonElement ts) ||
            ts.ValueKind != JsonValueKind.Number || !ts.TryGetUInt32(out stamp) ||
            !info.TryGetProperty("virtualSize", out JsonElement vs) ||
            vs.ValueKind != JsonValueKind.Number || !vs.TryGetUInt32(out size))
            return false;

        string? version = null;
        if (info.TryGetProperty("version", out JsonElement versionElement) && versionElement.ValueKind == JsonValueKind.String)
            version = versionElement.GetString();
        if (string.IsNullOrWhiteSpace(version) && insider)
            version = GetAssemblyVersion(windowsVersions);
        if (version == null)
            return false;

        Match match = Regex.Match(version, @"^(\d+)\.(\d+)\.(\d+)\.(\d+)");
        return match.Success &&
            int.TryParse(match.Groups[1].Value, out int major) && major >= 10 &&
            int.TryParse(match.Groups[3].Value, out build) &&
            int.TryParse(match.Groups[4].Value, out ubr);
    }

    /// <summary>Gets release IDs or Insider update build IDs from version metadata.</summary>
    /// <param name="windowsVersions">Version metadata from the index.</param>
    /// <param name="insider">Whether the index contains Insider builds.</param>
    private static IEnumerable<string> GetVersionIds(JsonElement windowsVersions, bool insider)
    {
        if (!insider)
        {
            foreach (JsonProperty version in windowsVersions.EnumerateObject())
                yield return version.Name;
            yield break;
        }

        foreach (JsonProperty update in GetInsiderUpdates(windowsVersions))
        {
            if (update.Value.TryGetProperty("updateInfo", out JsonElement info) &&
                info.TryGetProperty("build", out JsonElement build) &&
                build.ValueKind == JsonValueKind.String &&
                !string.IsNullOrWhiteSpace(build.GetString()))
                yield return build.GetString()!;
        }
    }

    /// <summary>Gets the Insider update records for a file.</summary>
    /// <param name="windowsVersions">Version metadata from the index.</param>
    private static IEnumerable<JsonProperty> GetInsiderUpdates(JsonElement windowsVersions)
    {
        if (windowsVersions.ValueKind == JsonValueKind.Object &&
            windowsVersions.TryGetProperty("builds", out JsonElement builds) &&
            builds.ValueKind == JsonValueKind.Object)
        {
            foreach (JsonProperty update in builds.EnumerateObject())
                yield return update;
        }
    }

    /// <summary>Gets an unambiguous assembly version for an Insider file.</summary>
    /// <param name="windowsVersions">Version metadata from the index.</param>
    private static string? GetAssemblyVersion(JsonElement windowsVersions)
    {
        string? version = null;
        foreach (JsonProperty update in GetInsiderUpdates(windowsVersions))
        {
            if (!update.Value.TryGetProperty("assemblies", out JsonElement assemblies) ||
                assemblies.ValueKind != JsonValueKind.Object)
                continue;

            foreach (JsonProperty assembly in assemblies.EnumerateObject())
            {
                if (!assembly.Value.TryGetProperty("assemblyIdentity", out JsonElement identity) ||
                    !identity.TryGetProperty("version", out JsonElement value) ||
                    value.ValueKind != JsonValueKind.String ||
                    string.IsNullOrWhiteSpace(value.GetString()))
                    continue;

                string current = value.GetString()!;
                if (version != null && version != current)
                    return null;
                version = current;
            }
        }
        return version;
    }

    /// <summary>Calculates the Winbindex hash folder for a file name.</summary>
    /// <param name="name">Binary file name.</param>
    private static string Bucket(string name)
    {
        uint hash = 5381;
        foreach (char character in name)
            hash = unchecked(hash * 33 + character);
        return (hash & 0xFF).ToString("x2");
    }
}

internal static class HttpDownloads
{
    /// <summary>Downloads bytes with retries for transient failures.</summary>
    /// <param name="http">HTTP client.</param>
    /// <param name="url">Download URL.</param>
    public static async Task<byte[]> GetBytesAsync(HttpClient http, string url)
    {
        for (int attempt = 0; ; attempt++)
        {
            try
            {
                return await http.GetByteArrayAsync(url);
            }
            catch (HttpRequestException e) when (e.StatusCode == System.Net.HttpStatusCode.NotFound)
            {
                throw;
            }
            catch (Exception e) when (attempt < 3 && e is HttpRequestException or IOException or TaskCanceledException)
            {
                await Task.Delay(1000 << attempt);
            }
        }
    }
}

internal static class PeInspector
{
    /// <summary>Reads the PE machine, timestamp, and image size.</summary>
    /// <param name="stream">Seekable PE input stream.</param>
    public static PeHeader Read(Stream stream)
    {
        Span<byte> dos = stackalloc byte[64];
        Span<byte> header = stackalloc byte[84];

        try
        {
            stream.Position = 0;
            stream.ReadExactly(dos);
            if (dos[0] != 'M' || dos[1] != 'Z')
                throw new InvalidDataException("not a PE file");

            int ntOffset = BinaryPrimitives.ReadInt32LittleEndian(dos[0x3C..]);
            if (ntOffset < 0 || (long)ntOffset + header.Length > stream.Length)
                throw new InvalidDataException("invalid PE header offset");

            stream.Position = ntOffset;
            stream.ReadExactly(header);
            if (BinaryPrimitives.ReadUInt32LittleEndian(header) != 0x00004550)
                throw new InvalidDataException("invalid PE signature");

            ushort optionalSize = BinaryPrimitives.ReadUInt16LittleEndian(header[20..]);
            ushort magic = BinaryPrimitives.ReadUInt16LittleEndian(header[24..]);
            if (optionalSize < 60 || (magic != 0x10B && magic != 0x20B) ||
                (long)ntOffset + 24 + optionalSize > stream.Length)
                throw new InvalidDataException("invalid PE optional header");

            return new PeHeader(
                BinaryPrimitives.ReadUInt16LittleEndian(header[4..]),
                BinaryPrimitives.ReadUInt32LittleEndian(header[8..]),
                BinaryPrimitives.ReadUInt32LittleEndian(header[80..]));
        }
        catch (EndOfStreamException e)
        {
            throw new InvalidDataException("truncated PE file", e);
        }
    }

    /// <summary>Checks a PE header against a candidate.</summary>
    /// <param name="header">Read PE header.</param>
    /// <param name="candidate">Expected PE identity.</param>
    public static bool Matches(PeHeader header, Candidate candidate)
    {
        return header.Machine == candidate.Machine &&
            header.Stamp == candidate.Stamp && header.Size == candidate.Size;
    }
}

internal sealed class TableBuilder
{
    /// <summary>Builds tables from the binaries in a directory.</summary>
    /// <param name="options">Command options.</param>
    public async Task<int> RunAsync(Options options)
    {
        options.Validate(
            ["scg", "tables-dir", "bin-dir", "arch-filter", "report"],
            ["sstc"],
            ["sstc-always", "allow-shrink", "dry-run"]);

        string scgPath = options.One("scg") ?? throw new ArgumentException("--scg is required");
        string tablesDir = options.One("tables-dir") ?? throw new ArgumentException("--tables-dir is required");
        string binDir = options.One("bin-dir", "binaries")!;
        string? archFilter = options.One("arch-filter");
        bool dryRun = options.Has("dry-run");
        bool allowShrink = options.Has("allow-shrink");
        string[] commands = options.Many("sstc");

        if (archFilter != null && !Catalog.Machines.ContainsKey(archFilter))
            throw new ArgumentException($"unknown arch {archFilter}");
        foreach (string command in commands)
        {
            if (string.IsNullOrWhiteSpace(command) || command.TrimStart().StartsWith('-'))
                throw new ArgumentException("--sstc needs the full command including the executable");
        }

        string scg = ProcessRunner.ResolveExe(scgPath) ??
            throw new FileNotFoundException($"scg not found: {scgPath} (looked in the current directory and next to sstool)");
        ScanResult scan = BinaryScanner.Scan(binDir);
        List<BinaryFile> binaries = scan.Binaries;
        if (archFilter != null)
            binaries = binaries.Where(binary => binary.Arch == archFilter).ToList();

        if (binaries.Count == 0)
            throw new InvalidOperationException($"no ntdll.dll / win32u.dll / iumdll.dll found in {binDir}");
        if (binaries.Select(binary => binary.Arch).Distinct().Count() > 1)
            throw new InvalidOperationException("files of several architectures found, select one with --arch-filter x64|arm64");

        Console.WriteLine($"{binaries.Count} binaries, tables: {Path.GetFullPath(tablesDir)}");
        List<Layout> layouts = await GenerateLayoutsAsync(scg, binaries);
        List<string> report = new();
        int written = WriteBestTables(layouts, tablesDir, dryRun, allowShrink, report);
        int rejected = scan.Skipped;

        foreach (Layout layout in layouts.Where(layout => layout.Problems.Count > 0))
        {
            rejected++;
            report.Add($"- REJECTED {layout.Binary.Arch} {layout.Binary.Kind} {layout.Binary.Build}.{layout.Binary.Ubr}: {string.Join(" | ", layout.Problems.Take(2))}");
        }

        Console.WriteLine(string.Join(Environment.NewLine, report));
        if (!dryRun && options.One("report") is string reportPath)
            File.WriteAllLines(reportPath, report);

        if (await RunSstcAsync(commands, dryRun, written, options.Has("sstc-always")) != 0)
            return 3;
        return rejected > 0 ? 1 : 0;
    }

    /// <summary>Runs scg and parses its output for each binary.</summary>
    /// <param name="scg">Path to scg.</param>
    /// <param name="binaries">Binaries to process.</param>
    private static async Task<List<Layout>> GenerateLayoutsAsync(string scg, List<BinaryFile> binaries)
    {
        List<Layout> layouts = new();
        foreach (BinaryFile binary in binaries)
        {
            ProcessResult result = await ProcessRunner.RunScgAsync(scg, binary.Path);
            ParsedTable table = Tables.Parse(result.Stdout);
            if (result.ExitCode != 0)
                table.Problems.Add($"scg exit code {result.ExitCode}: {result.Stderr.Trim().Split('\n').LastOrDefault()?.Trim()}");

            // Exports without a syscall number, reported by scg on stderr, are information and not an error.
            List<string> placeholders = FindScgNames(result.Stderr, "placeholder");
            List<string> nonSyscalls = FindScgNames(result.Stderr, "known non-syscall");
            layouts.Add(new Layout(binary, table, placeholders, nonSyscalls));
        }
        return layouts;
    }

    /// <summary>Finds export names in scg diagnostics.</summary>
    /// <param name="stderr">scg standard error.</param>
    /// <param name="category">Diagnostic category.</param>
    private static List<string> FindScgNames(string stderr, string category)
    {
        string pattern = @"^scg: " + Regex.Escape(category) + @" (\S+) rva=";
        return Regex.Matches(stderr, pattern, RegexOptions.Multiline)
            .Select(match => match.Groups[1].Value).ToList();
    }

    /// <summary>Writes the best valid table for each kind and build.</summary>
    /// <param name="layouts">Generated table layouts.</param>
    /// <param name="directory">Table output directory.</param>
    /// <param name="dryRun">Whether writes are disabled.</param>
    /// <param name="allowShrink">Whether smaller tables may replace existing ones.</param>
    /// <param name="report">Report lines to append.</param>
    private static int WriteBestTables(List<Layout> layouts, string directory, bool dryRun, bool allowShrink, List<string> report)
    {
        int written = 0;
        var groups = layouts.Where(layout => layout.Problems.Count == 0)
            .GroupBy(layout => (layout.Binary.Kind, layout.Binary.Build))
            .OrderBy(group => group.Key.Kind).ThenBy(group => group.Key.Build);

        foreach (var group in groups)
        {
            // Most entries wins, ties go to the highest UBR.
            Layout best = group.OrderByDescending(layout => layout.Table.Entries.Count)
                .ThenByDescending(layout => layout.Binary.Ubr).First();
            string path = Path.Combine(directory, group.Key.Kind, $"{group.Key.Build}.txt");
            string line = $"- **{best.Binary.Arch} {group.Key.Kind} {group.Key.Build}**: {best.Table.Entries.Count} entries from UBR {best.Binary.Ubr}";

            if (!File.Exists(path))
            {
                line += dryRun ? " - WOULD ADD" : " - NEW";
                if (!dryRun)
                {
                    Tables.Write(path, best.Table.Order, false);
                    written++;
                }
            }
            else
            {
                string existingText = File.ReadAllText(path);
                ParsedTable existing = Tables.Parse(existingText);
                if (existing.Problems.Count > 0)
                    throw new InvalidDataException($"invalid existing table {path}: {string.Join(" | ", existing.Problems.Take(2))}");

                if (Tables.Equal(existing.Entries, best.Table.Entries))
                {
                    line += " - unchanged";
                }
                else if (best.Table.Entries.Count < existing.Entries.Count && !allowShrink)
                {
                    TableDiff diff = Tables.Explain(existing.Entries, best.Table.Entries);
                    line += $" - KEPT existing ({existing.Entries.Count} entries > {best.Table.Entries.Count}), would remove {diff.Removed.Count}: " +
                        $"{string.Join(", ", diff.Removed.Take(8))} (--allow-shrink applies it)";
                }
                else
                {
                    TableDiff diff = Tables.Explain(existing.Entries, best.Table.Entries);
                    line += $" - {(dryRun ? "WOULD UPDATE" : "UPDATED")}: +{diff.Added.Count} -{diff.Removed.Count} {diff.Shifted} shifted, order_ok={diff.OrderOk}";
                    if (diff.Added.Count > 0)
                        line += ", added " + string.Join(", ", diff.Added.Take(8));
                    if (diff.Removed.Count > 0)
                        line += ", removed " + string.Join(", ", diff.Removed.Take(8));
                    if (!dryRun)
                    {
                        Tables.Write(path, best.Table.Order, existingText.Contains("\r\n"));
                        written++;
                    }
                }
            }

            report.Add(line);
            AddDiagnostics(best, report);
        }
        return written;
    }

    /// <summary>Adds scg diagnostics and ID gaps to the report.</summary>
    /// <param name="layout">Selected layout.</param>
    /// <param name="report">Report lines to append.</param>
    private static void AddDiagnostics(Layout layout, List<string> report)
    {
        if (layout.Placeholders.Count > 0)
            report.Add($"  - placeholders (export without syscall number, not in table): {layout.Placeholders.Count}, e.g. {string.Join(", ", layout.Placeholders.Take(5))}");
        if (layout.NonSyscalls.Count > 0)
            report.Add("  - known non-syscalls (not in table): " + string.Join(", ", layout.NonSyscalls));

        GapSummary gaps = Tables.FindGaps(layout.Table.Entries);
        if (gaps.Count > 0)
            report.Add($"  - id gaps: {gaps.Count} (first {string.Join(", ", gaps.First)})");
    }

    /// <summary>Runs configured sstc commands when appropriate.</summary>
    /// <param name="commands">Full shell commands.</param>
    /// <param name="dryRun">Whether execution is disabled.</param>
    /// <param name="written">Number of changed tables.</param>
    /// <param name="always">Whether to run without changed tables.</param>
    private static async Task<int> RunSstcAsync(string[] commands, bool dryRun, int written, bool always)
    {
        if (commands.Length == 0)
            return 0;
        if (dryRun)
        {
            Console.WriteLine("dry run: sstc not run");
            return 0;
        }
        if (written == 0 && !always)
        {
            Console.WriteLine("no tables changed: sstc not run (--sstc-always runs it anyway)");
            return 0;
        }

        // sstc composes one table type per run, so several commands are normal. All of them are tried.
        int failed = 0;
        foreach (string command in commands)
        {
            Console.WriteLine($"running: {command}");
            int exitCode = await ProcessRunner.RunShellAsync(command);
            if (exitCode != 0)
            {
                failed++;
                Console.Error.WriteLine($"sstc command failed with exit code {exitCode}: {command}");
            }
        }
        return failed;
    }
}

internal static class BinaryScanner
{
    /// <summary>Finds supported binaries and reads their architecture and version.</summary>
    /// <param name="directory">Directory to scan recursively.</param>
    public static ScanResult Scan(string directory)
    {
        if (!Directory.Exists(directory))
            throw new DirectoryNotFoundException($"{directory} not found");

        Dictionary<string, string> kinds = Catalog.Kinds.ToDictionary(
            pair => pair.Value, pair => pair.Key, StringComparer.OrdinalIgnoreCase);
        List<BinaryFile> result = new();
        int skipped = 0;

        foreach (string path in Directory.EnumerateFiles(directory, "*", SearchOption.AllDirectories))
        {
            if (!kinds.TryGetValue(Path.GetFileName(path), out string? kind))
                continue;

            PeHeader header;
            try
            {
                using FileStream stream = File.OpenRead(path);
                header = PeInspector.Read(stream);
            }
            catch (Exception e) when (e is InvalidDataException or IOException or UnauthorizedAccessException)
            {
                Console.Error.WriteLine($"skip ({e.Message}): {path}");
                skipped++;
                continue;
            }

            string? arch = header.Machine switch
            {
                0x8664 => "x64",
                0xAA64 => "arm64",
                _ => null
            };
            if (arch == null)
            {
                Console.Error.WriteLine($"skip (machine {header.Machine:X4}): {path}");
                skipped++;
                continue;
            }

            if (!TryGetVersion(path, out int build, out int ubr))
            {
                Console.Error.WriteLine($"skip (no version, name the folder <build>.<ubr>): {path}");
                skipped++;
                continue;
            }
            result.Add(new BinaryFile(path, arch, kind, build, ubr));
        }

        result = result.OrderBy(binary => binary.Arch).ThenBy(binary => binary.Kind)
            .ThenBy(binary => binary.Build).ThenBy(binary => binary.Ubr).ToList();
        return new ScanResult(result, skipped);
    }

    /// <summary>Gets the file version or a version embedded in its path.</summary>
    /// <param name="path">Binary file path.</param>
    /// <param name="build">Build number.</param>
    /// <param name="ubr">Update build revision.</param>
    private static bool TryGetVersion(string path, out int build, out int ubr)
    {
        build = 0;
        ubr = 0;
        try
        {
            FileVersionInfo version = FileVersionInfo.GetVersionInfo(path);
            build = version.FileBuildPart;
            ubr = version.FilePrivatePart;
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException)
        {
            Console.Error.WriteLine($"warn: cannot read version from {path}: {e.Message}");
        }

        if (build != 0)
            return true;

        Match match = Regex.Match(path, @"(\d{4,5})[.\-_](\d+)");
        return match.Success &&
            int.TryParse(match.Groups[1].Value, out build) &&
            int.TryParse(match.Groups[2].Value, out ubr) &&
            build != 0;
    }
}

internal static class ProcessRunner
{
    /// <summary>Runs scg with a timeout and captures its output.</summary>
    /// <param name="scg">Path to scg.</param>
    /// <param name="file">Binary to inspect.</param>
    public static async Task<ProcessResult> RunScgAsync(string scg, string file)
    {
        ProcessStartInfo start = new(scg)
        {
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            UseShellExecute = false,
            CreateNoWindow = true
        };
        start.ArgumentList.Add(Path.GetFullPath(file));

        using Process process = Process.Start(start) ?? throw new InvalidOperationException("cannot start scg");
        Task<string> stdout = process.StandardOutput.ReadToEndAsync();
        Task<string> stderr = process.StandardError.ReadToEndAsync();
        using CancellationTokenSource timeout = new(TimeSpan.FromSeconds(120));

        try
        {
            await process.WaitForExitAsync(timeout.Token);
        }
        catch (OperationCanceledException) when (timeout.IsCancellationRequested)
        {
            try
            {
                process.Kill(true);
            }
            catch (InvalidOperationException) when (process.HasExited)
            {
            }
            await process.WaitForExitAsync();
            await Task.WhenAll(stdout, stderr);
            return new ProcessResult(-1, "", "scg timeout");
        }

        return new ProcessResult(process.ExitCode, await stdout, await stderr);
    }

    /// <summary>Finds an executable in the current directory or beside sstool.</summary>
    /// <param name="path">Executable path.</param>
    public static string? ResolveExe(string path)
    {
        if (File.Exists(path))
            return Path.GetFullPath(path);
        if (Path.IsPathRooted(path))
            return null;

        string beside = Path.Combine(AppContext.BaseDirectory, path);
        return File.Exists(beside) ? beside : null;
    }

    /// <summary>Runs an explicitly supplied shell command.</summary>
    /// <param name="command">Full command, including executable.</param>
    public static async Task<int> RunShellAsync(string command)
    {
        ProcessStartInfo start;
        if (OperatingSystem.IsWindows())
        {
            start = new ProcessStartInfo("cmd.exe", "/c " + command);
        }
        else
        {
            start = new ProcessStartInfo("sh");
            start.ArgumentList.Add("-c");
            start.ArgumentList.Add(command);
        }
        start.UseShellExecute = false;

        // Executables next to sstool (e.g. sstc.exe) are found regardless of the current directory.
        start.Environment["PATH"] = AppContext.BaseDirectory.TrimEnd(Path.DirectorySeparatorChar) +
            Path.PathSeparator + Environment.GetEnvironmentVariable("PATH");
        using Process process = Process.Start(start) ?? throw new InvalidOperationException("cannot start command");
        await process.WaitForExitAsync();
        return process.ExitCode;
    }
}

internal static class Tables
{
    private static readonly Regex TableLine = new(@"^[A-Za-z_]\w*\t[0-9]+$", RegexOptions.Compiled);

    /// <summary>Strictly parses table text and preserves its line order.</summary>
    /// <param name="text">Table text.</param>
    public static ParsedTable Parse(string text)
    {
        Dictionary<string, int> entries = new();
        List<string> order = new();
        List<string> problems = new();

        foreach (string raw in text.Split('\n'))
        {
            string line = raw.TrimEnd('\r');
            if (line.Length == 0)
                continue;
            if (!TableLine.IsMatch(line))
            {
                problems.Add($"non-table line: '{line}'");
                continue;
            }

            int tab = line.IndexOf('\t');
            string name = line[..tab];
            if (!int.TryParse(line[(tab + 1)..], NumberStyles.None, CultureInfo.InvariantCulture, out int id))
            {
                problems.Add($"invalid id for {name}");
                continue;
            }
            if (!entries.TryAdd(name, id))
            {
                problems.Add($"duplicate name: {name}");
                continue;
            }
            order.Add(line);
        }

        if (entries.Count == 0)
            problems.Add("empty table");
        else if (entries.Values.Distinct().Count() != entries.Count)
            problems.Add("duplicate ids");
        return new ParsedTable(entries, order, problems);
    }

    /// <summary>Writes a table with the requested newline style.</summary>
    /// <param name="path">Output file path.</param>
    /// <param name="lines">Table lines.</param>
    /// <param name="crlf">Whether to use CRLF newlines.</param>
    public static void Write(string path, List<string> lines, bool crlf)
    {
        string newline = crlf ? "\r\n" : "\n";
        byte[] data = new UTF8Encoding(false).GetBytes(string.Join(newline, lines) + newline);
        AtomicFile.WriteBytes(path, data);
    }

    /// <summary>Checks whether two tables have identical entries.</summary>
    /// <param name="left">First table.</param>
    /// <param name="right">Second table.</param>
    public static bool Equal(Dictionary<string, int> left, Dictionary<string, int> right)
    {
        return left.Count == right.Count &&
            left.All(entry => right.TryGetValue(entry.Key, out int id) && id == entry.Value);
    }

    /// <summary>Summarizes missing IDs without allocating the full range.</summary>
    /// <param name="entries">Table entries.</param>
    public static GapSummary FindGaps(Dictionary<string, int> entries)
    {
        List<int> ids = entries.Values.OrderBy(id => id).ToList();
        List<long> first = new();
        long count = 0;
        for (int index = 1; index < ids.Count; index++)
        {
            long start = (long)ids[index - 1] + 1;
            long end = ids[index];
            count += end - start;
            for (long id = start; id < end && first.Count < 5; id++)
                first.Add(id);
        }
        return new GapSummary(count, first);
    }

    /// <summary>Compares names, IDs, and relative ordering between tables.</summary>
    /// <param name="old">Existing table entries.</param>
    /// <param name="current">New table entries.</param>
    public static TableDiff Explain(Dictionary<string, int> old, Dictionary<string, int> current)
    {
        // Surviving names should keep their relative order; everything else is an insert or a removal.
        List<string> common = old.Where(entry => current.ContainsKey(entry.Key))
            .OrderBy(entry => entry.Value).Select(entry => entry.Key).ToList();
        List<int> ids = common.Select(name => current[name]).ToList();
        return new TableDiff(
            ids.SequenceEqual(ids.OrderBy(id => id)),
            current.Keys.Where(name => !old.ContainsKey(name)).OrderBy(name => current[name]).ToList(),
            old.Keys.Where(name => !current.ContainsKey(name)).OrderBy(name => old[name]).ToList(),
            common.Count(name => old[name] != current[name]));
    }
}

internal static class AtomicFile
{
    /// <summary>Writes a file through a temporary file in the same directory.</summary>
    /// <param name="path">Destination path.</param>
    /// <param name="data">File contents.</param>
    public static void WriteBytes(string path, byte[] data)
    {
        string fullPath = Path.GetFullPath(path);
        string directory = Path.GetDirectoryName(fullPath)!;
        Directory.CreateDirectory(directory);
        string temporary = Path.Combine(directory, $".{Path.GetFileName(fullPath)}.{Guid.NewGuid():N}.tmp");

        try
        {
            File.WriteAllBytes(temporary, data);
            File.Move(temporary, fullPath, overwrite: true);
        }
        finally
        {
            if (File.Exists(temporary))
                File.Delete(temporary);
        }
    }
}

internal sealed record Candidate(int Build, int Ubr, ushort Machine, uint Stamp, uint Size, string[] Versions);
internal sealed record FetchResult(int Selected, int Downloaded, int Problems);
internal sealed record PeHeader(ushort Machine, uint Stamp, uint Size);
internal sealed record BinaryFile(string Path, string Arch, string Kind, int Build, int Ubr);
internal sealed record ScanResult(List<BinaryFile> Binaries, int Skipped);
internal sealed record ProcessResult(int ExitCode, string Stdout, string Stderr);
internal sealed record ParsedTable(Dictionary<string, int> Entries, List<string> Order, List<string> Problems);
internal sealed record Layout(BinaryFile Binary, ParsedTable Table, List<string> Placeholders, List<string> NonSyscalls)
{
    public List<string> Problems => Table.Problems;
}
internal sealed record TableDiff(bool OrderOk, List<string> Added, List<string> Removed, int Shifted);
internal sealed record GapSummary(long Count, List<long> First);