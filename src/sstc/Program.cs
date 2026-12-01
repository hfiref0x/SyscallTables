/*******************************************************************************
*
*  (C) COPYRIGHT AUTHORS, 2014 - 2026
*
*  TITLE:       PROGRAM.CS
*
*  VERSION:     3.00
*
*  DATE:        30 Nov 2026
*
*  SSTC entrypoint - System Service Table Composer
* 
* THIS CODE AND INFORMATION IS PROVIDED "AS IS" WITHOUT WARRANTY OF
* ANY KIND, EITHER EXPRESSED OR IMPLIED, INCLUDING BUT NOT LIMITED
* TO THE IMPLIED WARRANTIES OF MERCHANTABILITY AND/OR FITNESS FOR A
* PARTICULAR PURPOSE.
*
*******************************************************************************/

using System.Diagnostics;
using System.Globalization;
using System.Net;
using System.Reflection;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;

namespace sstc;

public enum TableType { Ntos, Win32k, Ium }
public enum OutputFormat { Markdown, Html, Csv, Json }

public class SyscallEntry
{
    public required string ServiceName { get; set; }
    public Dictionary<string, int> TableIndexes { get; set; } = new();
}

public class CommandLineArguments
{
    public OutputFormat OutputFormat { get; set; } = OutputFormat.Markdown;
    public TableType TableType { get; set; } = TableType.Ntos;
    public string TablesDirectory { get; set; } = "tables";
    public bool ValidateOnly { get; set; }
    public bool Verbose { get; set; }
    public bool Help { get; set; }

    public static CommandLineArguments? Parse(string[] args)
    {
        var result = new CommandLineArguments();
        bool hasTableTypeSpecified = false;
        bool hasFormatSpecified = false;

        bool SetFormat(OutputFormat format)
        {
            if (hasFormatSpecified && result.OutputFormat != format)
            {
                Console.WriteLine("Error: Output format parameters are mutually exclusive");
                return false;
            }
            result.OutputFormat = format;
            hasFormatSpecified = true;
            return true;
        }

        for (int i = 0; i < args.Length; i++)
        {
            string arg = args[i].ToLowerInvariant();

            switch (arg)
            {
                case "-h":
                case "--html":
                    if (!SetFormat(OutputFormat.Html)) return null;
                    break;
                case "-c":
                case "--csv":
                    if (!SetFormat(OutputFormat.Csv)) return null;
                    break;
                case "-j":
                case "--json":
                    if (!SetFormat(OutputFormat.Json)) return null;
                    break;
                case "-w":
                case "--win32k":
                    if (hasTableTypeSpecified && result.TableType != TableType.Win32k)
                    {
                        Console.WriteLine("Error: Table type parameters are mutually exclusive");
                        return null;
                    }
                    result.TableType = TableType.Win32k;
                    hasTableTypeSpecified = true;
                    break;
                case "-ium":
                case "--ium":
                    if (hasTableTypeSpecified && result.TableType != TableType.Ium)
                    {
                        Console.WriteLine("Error: Table type parameters are mutually exclusive");
                        return null;
                    }
                    result.TableType = TableType.Ium;
                    hasTableTypeSpecified = true;
                    break;
                case "-d":
                case "--dir":
                    if (i + 1 < args.Length && !args[i + 1].StartsWith("-"))
                    {
                        result.TablesDirectory = args[++i];
                    }
                    else
                    {
                        Console.WriteLine("-d found but input tables directory is not specified, default will be used");
                    }
                    break;
                case "--validate":
                    result.ValidateOnly = true;
                    break;
                case "-v":
                case "--verbose":
                    result.Verbose = true;
                    break;
                case "--help":
                case "-?":
                case "/?":
                    result.Help = true;
                    break;
                default:
                    Console.WriteLine($"Unrecognized command \"{args[i]}\"");
                    return null;
            }
        }

        return result;
    }

    public static void ShowHelp()
    {
        Console.WriteLine("sstc [options]");
        Console.WriteLine("Options:");
        Console.WriteLine("  -d, --dir <path>  - Specify tables directory to combine, default value \"tables\"");
        Console.WriteLine("  -h, --html        - Output result as HTML table");
        Console.WriteLine("  -c, --csv         - Output result as CSV file");
        Console.WriteLine("  -j, --json        - Output result as JSON file");
        Console.WriteLine("  -w, --win32k      - Combine win32k syscalls, default is ntos");
        Console.WriteLine("  -ium, --ium       - Combine ium syscalls");
        Console.WriteLine("  --validate        - Validate table files without generating output");
        Console.WriteLine("  -v, --verbose     - Show detailed processing information");
        Console.WriteLine("  --help, -?        - Show this help (note: -h selects HTML output)");
        Console.WriteLine("  Note: Default output format is Markdown if not specified otherwise");
        Console.WriteLine("  Note: One table type is combined per run; the result is written to the current");
        Console.WriteLine("        directory (syscalls.*, w32ksyscalls.* or iumsyscalls.*), replacing an existing file");
    }
}

public class SyscallTableProcessor
{
    private const int MaxWarningsShown = 20;
    private static readonly Regex FirstNumber = new("[0-9]+", RegexOptions.Compiled);

    private readonly string[] _tableFiles;
    private readonly List<SyscallEntry> _entries = new();
    private readonly List<string> _tableVersions = new();
    private readonly List<string> _warnings = new();
    private readonly bool _verbose;
    private int _entriesProcessed = 0;
    private int _blankLines = 0;
    private int _invalidLines = 0;

    public int WarningCount => _warnings.Count;
    public int ServiceCount => _entries.Count;
    public IReadOnlyList<string> TableVersions => _tableVersions;

    public SyscallTableProcessor(string[] tableFiles, bool verbose)
    {
        ArgumentNullException.ThrowIfNull(tableFiles);
        _tableFiles = (string[])tableFiles.Clone();
        _verbose = verbose;
        Array.Sort(_tableFiles, CompareTableFiles);
    }

    // Files whose name contains a number come first, ordered by the first number in the name.
    // Equal numbers and files without a number are ordered by name, which keeps the order complete and deterministic between runs.
    private static int CompareTableFiles(string a, string b)
    {
        string nameA = Path.GetFileNameWithoutExtension(a);
        string nameB = Path.GetFileNameWithoutExtension(b);
        Match matchA = FirstNumber.Match(nameA);
        Match matchB = FirstNumber.Match(nameB);

        if (matchA.Success != matchB.Success)
            return matchA.Success ? -1 : 1;

        if (matchA.Success)
        {
            int result = CompareNumbers(matchA.Value, matchB.Value);
            if (result != 0)
                return result;
        }

        return NaturalCompare(nameA, nameB);
    }

    private static bool IsDigit(char c) => c >= '0' && c <= '9';

    private static int CompareNumbers(string a, string b)
    {
        a = a.TrimStart('0');
        b = b.TrimStart('0');
        return a.Length != b.Length ? a.Length.CompareTo(b.Length) : string.CompareOrdinal(a, b);
    }

    private static int NaturalCompare(string a, string b)
    {
        int i = 0, j = 0;

        while (i < a.Length && j < b.Length)
        {
            if (IsDigit(a[i]) && IsDigit(b[j]))
            {
                int startA = i, startB = j;
                while (i < a.Length && IsDigit(a[i])) i++;
                while (j < b.Length && IsDigit(b[j])) j++;

                int result = CompareNumbers(a[startA..i], b[startB..j]);
                if (result != 0)
                    return result;
            }
            else
            {
                int result = a[i].CompareTo(b[j]);
                if (result != 0)
                    return result;
                i++;
                j++;
            }
        }

        int rest = (a.Length - i).CompareTo(b.Length - j);
        return rest != 0 ? rest : string.CompareOrdinal(a, b);
    }

    private void Warn(string message) => _warnings.Add(message);

    public bool ProcessFiles()
    {
        var sw = Stopwatch.StartNew();

        foreach (string tablePath in _tableFiles)
        {
            string tableVersion = Path.GetFileNameWithoutExtension(tablePath);
            string fileName = Path.GetFileName(tablePath);
            _tableVersions.Add(tableVersion);

            try
            {
                string[] lines = File.ReadAllLines(tablePath);
                if (_verbose)
                    Console.WriteLine($"Processing {tablePath} with {lines.Length} entries");

                var namesInFile = new HashSet<string>(StringComparer.Ordinal);
                var idsInFile = new Dictionary<int, string>();
                int validInFile = 0;

                foreach (string line in lines)
                {
                    if (string.IsNullOrWhiteSpace(line))
                    {
                        _blankLines++;
                        continue;
                    }

                    int tabIndex = line.IndexOf('\t');
                    if (tabIndex <= 0)
                    {
                        Warn($"{fileName}: invalid line format: {line}");
                        _invalidLines++;
                        continue;
                    }

                    string serviceName = line[..tabIndex];
                    if (!int.TryParse(line[(tabIndex + 1)..], NumberStyles.Integer, CultureInfo.InvariantCulture, out int syscallId) ||
                        syscallId < 0)
                    {
                        Warn($"{fileName}: invalid syscall ID: {line}");
                        _invalidLines++;
                        continue;
                    }

                    if (!namesInFile.Add(serviceName))
                        Warn($"{fileName}: duplicate service name {serviceName}, the last value ({syscallId}) is used");

                    if (idsInFile.TryGetValue(syscallId, out string? other) && other != serviceName)
                        Warn($"{fileName}: ID {syscallId} is used by both {other} and {serviceName}");
                    else
                        idsInFile[syscallId] = serviceName;

                    var entry = FindOrCreateEntry(serviceName);
                    entry.TableIndexes[tableVersion] = syscallId;
                    _entriesProcessed++;
                    validInFile++;
                }

                if (validInFile == 0)
                    Warn($"{fileName}: no valid entries");
            }
            catch (Exception ex)
            {
                Console.WriteLine($"Error processing file {tablePath}: {ex.Message}");
                return false;
            }
        }

        sw.Stop();

        int shown = _verbose ? _warnings.Count : Math.Min(_warnings.Count, MaxWarningsShown);
        for (int i = 0; i < shown; i++)
            Console.WriteLine($"Warning: {_warnings[i]}");
        if (shown < _warnings.Count)
            Console.WriteLine($"Warning: {_warnings.Count - shown} more warnings, use -v to see all");

        if (_verbose)
        {
            Console.WriteLine($"Processing completed in {sw.ElapsedMilliseconds}ms:");
            Console.WriteLine($"  - Files processed: {_tableFiles.Length}");
            Console.WriteLine($"  - Unique services found: {_entries.Count}");
            Console.WriteLine($"  - Total entries processed: {_entriesProcessed}");
            Console.WriteLine($"  - Blank lines skipped: {_blankLines}");
            Console.WriteLine($"  - Invalid lines skipped: {_invalidLines}");
        }

        return true;
    }

    private SyscallEntry FindOrCreateEntry(string serviceName)
    {
        int low = 0, high = _entries.Count - 1;

        while (low <= high)
        {
            int mid = (low + high) / 2;
            int comparison = string.Compare(_entries[mid].ServiceName, serviceName, StringComparison.Ordinal);

            if (comparison == 0)
                return _entries[mid];
            else if (comparison < 0)
                low = mid + 1;
            else
                high = mid - 1;
        }

        var newEntry = new SyscallEntry { ServiceName = serviceName };
        _entries.Insert(low, newEntry);
        return newEntry;
    }

    public void WriteMarkdownTable(string outputPath)
    {
        var header = new StringBuilder("|#|ServiceName|");
        foreach (string version in _tableVersions) header.Append(version).Append('|');

        var divider = new StringBuilder("|---|---|");
        for (int i = 0; i < _tableVersions.Count; i++) divider.Append("---|");

        using var writer = new StreamWriter(outputPath, false, Encoding.UTF8);
        writer.WriteLine(header);
        writer.WriteLine(divider);

        int index = 1;
        foreach (var entry in _entries)
        {
            var row = new StringBuilder($"|{index}|{entry.ServiceName}|");
            foreach (string version in _tableVersions)
            {
                if (entry.TableIndexes.TryGetValue(version, out int syscallId))
                    row.Append(syscallId);
                row.Append('|');
            }
            writer.WriteLine(row);
            index++;
        }

        Console.WriteLine($"Markdown table written to {outputPath}");
    }

    public void WriteCsvTable(string outputPath)
    {
        using var writer = new StreamWriter(outputPath, false, Encoding.UTF8);
        writer.Write("Index,ServiceName");
        foreach (string version in _tableVersions)
        {
            writer.Write(",");
            writer.Write(EscapeCsvField(version));
        }
        writer.WriteLine();

        int index = 1;
        foreach (var entry in _entries)
        {
            writer.Write($"{index},{EscapeCsvField(entry.ServiceName)}");
            foreach (string version in _tableVersions)
            {
                writer.Write(",");
                if (entry.TableIndexes.TryGetValue(version, out int syscallId))
                    writer.Write(syscallId);
            }
            writer.WriteLine();
            index++;
        }

        Console.WriteLine($"CSV table written to {outputPath}");
    }

    private static string EscapeCsvField(string field) =>
        (field.Contains(",") || field.Contains("\"") || field.Contains("\n") || field.Contains("\r"))
            ? $"\"{field.Replace("\"", "\"\"")}\""
            : field;

    private Dictionary<string, string> ComputeFirstSeenVersions()
    {
        var firstSeen = new Dictionary<string, string>();
        foreach (var entry in _entries)
        {
            foreach (var version in _tableVersions)
            {
                if (entry.TableIndexes.ContainsKey(version))
                {
                    if (!firstSeen.ContainsKey(entry.ServiceName))
                        firstSeen[entry.ServiceName] = version;
                    break;
                }
            }
        }
        return firstSeen;
    }

    private const string HtmlCss = """
        body{font-family:"Segoe UI",-apple-system,BlinkMacSystemFont,Roboto,"Helvetica Neue",sans-serif;line-height:1.4;color:#333;background-color:#fff;padding:0 5vw 90vh}
        h1{font-size:1.6em;margin:.8em 0 .2em}
        .scope{margin:0 0 1em;color:#444}
        .scope-badge{display:inline-block;padding:.05em .6em;margin-right:.5em;border-radius:4px;background:#666;color:#fff;font-weight:700}
        table{margin:1em 0;border-collapse:collapse;border:.1em solid #d6d6d6;width:100%}
        caption{text-align:left;padding:.25em .5em .5em;font-size:1.2em;font-weight:700}
        th,td{padding:.25em .5em .25em 1em;vertical-align:text-top;text-align:left;text-indent:-.5em;border:.1em solid #d6d6d6}
        th{vertical-align:bottom;background-color:#666;color:#fff;position:sticky;top:0;z-index:2}
        tr:nth-child(even){background-color:rgba(0,0,0,.05)}
        tr:nth-child(odd){background-color:rgba(255,255,255,.05)}
        .search-box{margin:1em 0;padding:.5em;width:100%;max-width:500px;font-size:1em;border:1px solid #ccc;border-radius:4px}
        .filter-container{display:flex;flex-wrap:wrap;gap:10px;margin:15px 0}
        .filter-item{cursor:pointer;padding:5px 10px;background-color:#eee;border-radius:4px;font-size:.9em}
        .filter-item.active{background-color:#666;color:#fff}
        .filter-button{cursor:pointer;padding:5px 10px;background-color:#555;color:#fff;border:none;border-radius:4px;margin-left:10px}
        th.filtered{background-color:#4b9e4a}
        .col-hidden{display:none}
        .highlight-diff{background-color:rgba(255,235,59,.3)!important;font-weight:700;color:#d32f2f}
        .highlight-same{background-color:rgba(76,175,80,.2)!important}
        """;

    private const string HtmlJs = """
        var activeColumns = [];

        function filterTable() {
          var query = document.getElementById("searchInput").value.toUpperCase();
          var rows = document.querySelector("table").getElementsByTagName("tr");
          for (var i = 1; i < rows.length; i++) {
            var cell = rows[i].getElementsByTagName("td")[1];
            if (cell) {
              rows[i].style.display = cell.textContent.toUpperCase().indexOf(query) > -1 ? "" : "none";
            }
          }
        }

        function setColumnVisibility(index, visible) {
          var rows = document.querySelector("table").getElementsByTagName("tr");
          for (var r = 0; r < rows.length; r++) {
            var cells = r === 0 ? rows[r].getElementsByTagName("th") : rows[r].getElementsByTagName("td");
            if (index < cells.length) {
              cells[index].classList.toggle("col-hidden", !visible);
            }
          }
        }

        function clearHighlighting() {
          document.querySelectorAll(".highlight-diff, .highlight-same").forEach(function (cell) {
            cell.classList.remove("highlight-diff", "highlight-same");
          });
        }

        function highlightDifferences() {
          // Always start clean, otherwise highlights of the previous selection stay visible.
          clearHighlighting();
          if (activeColumns.length <= 1) return;

          var rows = document.querySelector("table").getElementsByTagName("tr");
          for (var r = 1; r < rows.length; r++) {
            var cells = rows[r].getElementsByTagName("td");
            var values = [];
            activeColumns.forEach(function (c) {
              if (c < cells.length) {
                var value = cells[c].textContent.trim();
                if (value) values.push(value);
              }
            });
            if (values.length < 2) continue;

            var same = values.every(function (v) { return v === values[0]; });
            activeColumns.forEach(function (c) {
              if (c < cells.length && cells[c].textContent.trim()) {
                cells[c].classList.add(same ? "highlight-same" : "highlight-diff");
              }
            });
          }
        }

        function toggleColumnFilter(index) {
          var position = activeColumns.indexOf(index);
          if (position > -1) activeColumns.splice(position, 1); else activeColumns.push(index);

          var headers = document.querySelectorAll("table th");
          for (var c = 2; c < headers.length; c++) {
            var selected = activeColumns.indexOf(c) > -1;
            headers[c].classList.toggle("filtered", selected);
            setColumnVisibility(c, activeColumns.length === 0 || selected);
          }
          highlightDifferences();
        }

        function showAllColumns() {
          document.querySelectorAll(".filter-item").forEach(function (chip) {
            chip.classList.remove("active");
          });
          activeColumns = [];
          var headers = document.querySelectorAll("table th");
          for (var c = 2; c < headers.length; c++) {
            headers[c].classList.remove("filtered");
            setColumnVisibility(c, true);
          }
          clearHighlighting();
        }

        function setupColumnFilters() {
          var headers = document.querySelectorAll("table th");
          var container = document.getElementById("filterContainer");
          for (var c = 2; c < headers.length; c++) {
            var chip = document.createElement("span");
            chip.className = "filter-item";
            chip.textContent = headers[c].textContent;
            chip.setAttribute("data-column", c);
            chip.onclick = function () {
              this.classList.toggle("active");
              toggleColumnFilter(parseInt(this.getAttribute("data-column"), 10));
            };
            container.appendChild(chip);
          }
          var button = document.createElement("button");
          button.className = "filter-button";
          button.textContent = "Show All";
          button.onclick = showAllColumns;
          container.appendChild(button);
        }

        window.onload = setupColumnFilters;
        """;

    public void WriteHtmlTable(string outputPath, TableType tableType)
    {
        var firstSeen = ComputeFirstSeenVersions();
        var grouped = _tableVersions
            .Select(version => _entries
                .Where(e => firstSeen[e.ServiceName] == version)
                .OrderBy(e => e.ServiceName, StringComparer.Ordinal)
                .ToList())
            .ToList();

        (string scopeName, string tableTitle) = tableType switch
        {
            TableType.Ium => ("IUM", "IUM (Isolated User Mode) System Service Table"),
            TableType.Win32k => ("Win32k", "Win32k System Service Table"),
            _ => ("Ntoskrnl", "Ntoskrnl (NT OS) System Service Table"),
        };

        string encodedTableTitle = WebUtility.HtmlEncode(tableTitle);
        string encodedScopeName = WebUtility.HtmlEncode(scopeName);

        string buildsText = _tableVersions.Count switch
        {
            0 => "no builds",
            1 => $"1 build: {_tableVersions[0]}",
            _ => $"{_tableVersions.Count} builds: {_tableVersions[0]} \u2013 {_tableVersions[^1]}",
        };

        using var writer = new StreamWriter(outputPath, false, Encoding.UTF8);

        writer.Write("<!DOCTYPE html><html lang=\"en\"><head><title>");
        writer.Write(encodedTableTitle);
        writer.Write("</title><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width,initial-scale=1\"><style>");
        writer.Write(HtmlCss);
        writer.Write("</style><script>");
        writer.Write(HtmlJs);
        writer.Write("</script></head><body>");

        writer.Write($"<header><h1>{encodedTableTitle}</h1>");
        writer.Write($"<p class=\"scope\"><span class=\"scope-badge\">Scope: {encodedScopeName}</span>");
        writer.Write($"{WebUtility.HtmlEncode(buildsText)} \u00B7 {_entries.Count} {(_entries.Count == 1 ? "service" : "services")}</p></header>");

        writer.Write("<input type=\"text\" id=\"searchInput\" class=\"search-box\" oninput=\"filterTable()\" placeholder=\"Search for syscalls...\" aria-label=\"Search for syscalls\">");
        writer.Write("<div id=\"filterContainer\" class=\"filter-container\">");
        writer.Write("<strong>Select:</strong>");
        writer.Write("</div>");

        writer.Write($"<table><caption>{encodedTableTitle}</caption><tr><th>#</th><th>ServiceName</th>");
        foreach (string version in _tableVersions)
            writer.Write($"<th>{WebUtility.HtmlEncode(version)}</th>");
        writer.Write("</tr>");

        int index = 1;
        foreach (var group in grouped)
        {
            foreach (var entry in group)
            {
                writer.Write($"<tr><td>{index}</td><td>{WebUtility.HtmlEncode(entry.ServiceName)}</td>");
                foreach (string v in _tableVersions)
                {
                    writer.Write("<td>");
                    if (entry.TableIndexes.TryGetValue(v, out int syscallId))
                        writer.Write(syscallId);
                    writer.Write("</td>");
                }
                writer.Write("</tr>");
                index++;
            }
        }

        writer.Write("</table></body></html>");
        Console.WriteLine($"HTML table written to {outputPath}");
    }

    public void WriteJsonTable(string outputPath)
    {
        var output = new
        {
            Builds = _tableVersions,
            Syscalls = _entries.Select(entry => new
            {
                Name = entry.ServiceName,
                Ids = _tableVersions.Select(ver =>
                    entry.TableIndexes.TryGetValue(ver, out int id) ? id : (int?)null
                ).ToArray()
            }).ToList()
        };

        var jsonOptions = new JsonSerializerOptions { WriteIndented = true };
        File.WriteAllText(outputPath, JsonSerializer.Serialize(output, jsonOptions));
        Console.WriteLine($"JSON table written to {outputPath}");
    }
}

class Program
{
    static int Main(string[] args)
    {
        CultureInfo.DefaultThreadCurrentCulture = CultureInfo.InvariantCulture;
        CultureInfo.DefaultThreadCurrentUICulture = CultureInfo.InvariantCulture;
        Thread.CurrentThread.CurrentCulture = CultureInfo.InvariantCulture;
        Thread.CurrentThread.CurrentUICulture = CultureInfo.InvariantCulture;

        Console.WriteLine("SSTC - System Service Table Composer");

        var assembly = Assembly.GetEntryAssembly();
        var hashId = assembly?.ManifestModule?.ModuleVersionId.ToString() ?? "<unknown>";
        Console.WriteLine($"Build MVID: {hashId}");

        if (args.Length == 0)
        {
            CommandLineArguments.ShowHelp();
            return 1;
        }

        var options = CommandLineArguments.Parse(args);
        if (options == null)
            return 2;

        if (options.Help)
        {
            CommandLineArguments.ShowHelp();
            return 0;
        }

        string subDir = options.TableType switch
        {
            TableType.Win32k => "win32k",
            TableType.Ium => "ium",
            _ => "ntos"
        };

        string lookupPath = Path.Combine(Directory.GetCurrentDirectory(), options.TablesDirectory, subDir);

        string[] tableFiles;
        try
        {
            tableFiles = Directory.GetFiles(lookupPath, "*.txt")
                .Where(f => string.Equals(Path.GetExtension(f), ".txt", StringComparison.OrdinalIgnoreCase))
                .ToArray();
            if (tableFiles.Length == 0)
            {
                Console.WriteLine($"No table files found in {lookupPath}");
                return 3;
            }
        }
        catch (Exception ex)
        {
            Console.WriteLine($"Error accessing directory {lookupPath}: {ex.Message}");
            return 4;
        }

        var processor = new SyscallTableProcessor(tableFiles, options.Verbose);
        if (!processor.ProcessFiles())
        {
            Console.WriteLine("Failed to process syscall tables.");
            return 5;
        }

        if (options.ValidateOnly)
        {
            if (processor.WarningCount > 0)
            {
                Console.WriteLine($"Table files have {processor.WarningCount} problem(s).");
                return 7;
            }
            Console.WriteLine("Table files validated successfully.");
            return 0;
        }

        string outputBaseName = options.TableType switch
        {
            TableType.Win32k => "w32ksyscalls",
            TableType.Ium => "iumsyscalls",
            _ => "syscalls",
        };

        try
        {
            string outputPath = Path.Combine(Directory.GetCurrentDirectory(),
                options.OutputFormat switch
                {
                    OutputFormat.Html => $"{outputBaseName}.html",
                    OutputFormat.Csv => $"{outputBaseName}.csv",
                    OutputFormat.Json => $"{outputBaseName}.json",
                    _ => $"{outputBaseName}.md"
                });

            switch (options.OutputFormat)
            {
                case OutputFormat.Html:
                    processor.WriteHtmlTable(outputPath, options.TableType);
                    break;
                case OutputFormat.Csv:
                    processor.WriteCsvTable(outputPath);
                    break;
                case OutputFormat.Json:
                    processor.WriteJsonTable(outputPath);
                    break;
                default:
                    processor.WriteMarkdownTable(outputPath);
                    break;
            }
        }
        catch (Exception ex)
        {
            Console.WriteLine($"Error writing output file: {ex.Message}");
            return 6;
        }

        return 0;
    }
}
