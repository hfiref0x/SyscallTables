# sstool manual

*Local pipeline for SyscallTables: fetch Windows binaries, extract syscall tables with scg, and compose them with sstc.*

## 1. Overview

- **sstool fetch** finds binaries through Winbindex and downloads them from the Microsoft symbol server. It supports release and Insider indexes.
- **sstool build** runs scg, validates its output, writes tables and optionally runs sstc.
- **scg** extracts syscall names and IDs from a single DLL. The 32-bit executable is `scg.exe`; the 64-bit executable is `scg64.exe`.
- **sstc** combines per-build tables into a comparison table.

The examples use `C:\SyscallTables` as the root directory and `scg64.exe` as the generator. Use `scg.exe` instead if using the 32-bit build.

## System requirements

- **Windows:** a Windows system capable of running the chosen scg executable. `scg.exe` is the x86-32 build; `scg64.exe` is the x64 build. The host need not match the architecture of the DLL being inspected.
- **.NET:** the .NET 10 runtime of the appropriate architecture for framework-dependent `sstool` and `sstc` builds. Self-contained published builds include their runtime.
- **Tools:** the updated `sstool`, `sstc`, and either `scg.exe` or `scg64.exe`. The examples assume their executables and any required runtime files are in `C:\SyscallTables`.
- **Access:** network access for fetching; read access to binaries and write access to output directories. Extraction and composition can run offline once the binaries are available.
- **Building from source:** the .NET 10 SDK for `sstool` and `sstc`; Visual Studio with the C++ toolset and Windows SDK for scg. The current scg project specifies the `v145` toolset.

Open Command Prompt and prepare the example environment:

```cmd
cd /d C:\SyscallTables
set "PATH=C:\SyscallTables;%PATH%"
```

The `PATH` change applies only to that Command Prompt. Adjust the tool locations or use full paths if your executables are elsewhere.
The scg project currently names its Win32 build `scg32.exe`; if yours has that name, use it wherever the examples specify `scg.exe` or `scg64.exe`.

## Third-party services

`sstool fetch` uses [Winbindex](https://winbindex.m417z.com/), a third-party index of Windows binaries, to discover files. The Insider index is published separately by Winbindex. The binaries themselves are downloaded from the Microsoft symbol server by default, not from Winbindex. Both services must be reachable and may change or remove data; index entries do not guarantee that a binary is downloadable. Use `--index-url` or `--symbol-url` to select an alternative endpoint when needed. Your network requests are visible to the services you use.

## 2. Concepts

- **Kinds:** `ntos` is `ntdll.dll`, `win32k` is `win32u.dll`, and `ium` is `iumdll.dll`.
- **Build and UBR:** the third and fourth parts of a file version, such as `10.0.26100.8472`, are build `26100` and UBR `8472`. The build names the table.
- **Insider update ID:** an update build such as `26220.8575`. It identifies an update in the Insider index; the version of a file in that update may be different.
- **Binaries:** stored as `<bin-dir>\<arch>\<build>.<ubr>\<file>`.
- **Tables:** stored as `<tables-dir>\<kind>\<build>.txt`, with one `name<TAB>id` line per syscall. New tables use LF; updates preserve the existing table's CRLF or LF style.

For each build and kind, `fetch` tries candidates in descending UBR order, including other candidates at the same UBR. `build` selects the valid scg result with the most entries; ties go to the highest UBR.

## 3. sstool fetch

```text
sstool fetch --winver <ids...> [--arch x64 arm64] [--kinds ntos win32k ium] [--bin-dir binaries]
             [--insider] [--index-url <template...>] [--symbol-url <template>]
sstool fetch --list [--insider] [--arch x64 arm64] [--kinds ntos]
```

- `--winver` selects one or more index IDs. It is required unless `--list` is used. Release examples include `11-24H2` and `22H2`; with `--insider`, use update build IDs such as `26220.8575`.
- `--list` prints available IDs and file counts instead of downloading.
- `--insider` selects Winbindex's Insider index. It does not merge Insider and release indexes.
- `--arch` selects one or more of `x64` and `arm64`. Default: `x64`.
- `--kinds` selects files. Default: `ntos win32k ium`; `--list` defaults to `ntos`.
- `--bin-dir` sets the binary directory. Default: `binaries`.
- `--index-url` overrides the selected index. `{file}` is the file name and `{bucket}` is its two-digit hash folder. Multiple templates are tried in order.
- `--symbol-url` overrides the symbol server template. `{file}` is the file name and `{key}` is the timestamp plus image size.

A cached or downloaded PE must match the expected **machine type, TimeDateStamp and SizeOfImage**. SHA-256 is not compared because signing variants can share a symbol-server key. Failed candidates, including timeouts and identity mismatches, are followed by the next candidate.

`--list` counts files whose index metadata is sufficient for selection; it does not prove that the symbol server has the file.

### Index locations

| Mode | Default index |
| --- | --- |
| Release x64 | `https://winbindex.m417z.com/data/by_filename_compressed/{file}.json.gz` |
| Release ARM64 | `https://m417z.github.io/winbindex-data-arm64/by_filename_compressed/{file}.json.gz` |
| Insider, both architectures | `https://m417z.com/winbindex-data-insider/by_filename_compressed/{bucket}/{file}.json.gz` |

For Insider files without a file version in the index, sstool uses the assembly version only when it is unambiguous. The selected file's build and UBR—not necessarily the update ID—determine its output path.

## 4. sstool build

```text
sstool build --scg <scg.exe|scg64.exe> --tables-dir <dir> [--bin-dir binaries] [--arch-filter x64|arm64]
             [--sstc "<command>" ...] [--sstc-always] [--allow-shrink] [--dry-run] [--report file]
```

- `--scg` is the scg executable (`scg.exe` or `scg64.exe`), looked up in the current directory and then next to sstool.
- `--tables-dir` is the directory containing the `ntos`, `win32k` and `ium` table folders.
- `--bin-dir` is scanned recursively for the three supported DLL names.
- `--arch-filter` selects one architecture. It is required if the usable files include both x64 and ARM64.
- `--dry-run` reports changes without writing tables or the report and without running sstc. It still runs scg.
- `--allow-shrink` allows a smaller result to replace an existing table.
- `--report` writes report lines to a file, except during a dry run.
- `--sstc` supplies full shell commands, including executables. Multiple commands run in order; all are attempted. They normally run only when a table changed.
- `--sstc-always` runs the supplied commands even if no table changed.

Build and UBR come from the file version, or from a `<build>.<ubr>` pattern in the path if the file version cannot be read. The architecture comes from the PE header.

A result is rejected if scg returns a nonzero exit code or its output is empty, malformed, or contains duplicate names or IDs. A malformed **existing** table causes an error rather than being overwritten. Earlier tables in the same run may already have been written.

sstool adds its own directory to the `PATH` used for `--sstc` commands. Run only trusted commands.

## 5. Complete release workflow

This example queries Windows 11 release IDs, fetches x64 binaries, extracts per-build tables and composes HTML tables. It assumes the Command Prompt setup in **System requirements**. Commands for `scg64.exe` can use `scg.exe` instead.

### Step 1: Query version IDs

```cmd
sstool fetch --list --arch x64 --kinds ntos win32k ium
```

Read each kind's list and choose the IDs you need. `files` is the number of indexed files, while `downloadable` counts entries with the metadata needed to construct a download request. It does not guarantee symbol-server availability. The IDs below are examples; substitute IDs present in your output.

### Step 2: Fetch binaries

```cmd
sstool fetch --winver 11-24H2 11-25H2 --arch x64 --kinds ntos win32k ium --bin-dir C:\SyscallTables\binaries-x64
echo %ERRORLEVEL%
```

Check warnings and the exit code before continuing. Binaries are placed under `C:\SyscallTables\binaries-x64\x64\<build>.<ubr>\`. Files from different version IDs can share a build.

### Step 3: Extract and review syscall tables

First inspect the proposed changes:

```cmd
sstool build --scg C:\SyscallTables\scg64.exe --bin-dir C:\SyscallTables\binaries-x64 --tables-dir C:\SyscallTables\tables\x64-w11 --arch-filter x64 --dry-run
echo %ERRORLEVEL%
```

Review the report, especially `REJECTED` and `KEPT existing` lines. Then write the tables:

```cmd
sstool build --scg C:\SyscallTables\scg64.exe --bin-dir C:\SyscallTables\binaries-x64 --tables-dir C:\SyscallTables\tables\x64-w11 --arch-filter x64 --report C:\SyscallTables\build-report.txt
echo %ERRORLEVEL%
```

Check the exit code and report before composing. Successful tables are written under `C:\SyscallTables\tables\x64-w11\ntos`, `win32k` and `ium`, using the binary build as the file name. If a binary is rejected, run scg directly as described in section 7.

### Step 4: Compose combined tables

Create a separate output directory so results do not overwrite another architecture's output:

```cmd
mkdir C:\SyscallTables\output\x64-w11
cd /d C:\SyscallTables\output\x64-w11
sstc.exe --html -v -d C:\SyscallTables\tables\x64-w11
echo %ERRORLEVEL%
sstc.exe --html -v -w -d C:\SyscallTables\tables\x64-w11
echo %ERRORLEVEL%
sstc.exe --html -v --ium -d C:\SyscallTables\tables\x64-w11
echo %ERRORLEVEL%
```

Check each exit code. The resulting `syscalls.html`, `w32ksyscalls.html` and `iumsyscalls.html` are in `C:\SyscallTables\output\x64-w11`. Each command reads one kind; omit a command if that kind has no tables. For a single invocation that runs sstc after extraction, use `--sstc` as described in section 10.

### Additional release examples

### x64

```cmd
sstool fetch --list --arch x64
sstool fetch --winver 11-21H2 11-22H2 11-23H2 11-24H2 11-25H2 11-26H1 --arch x64 --kinds ntos win32k ium --bin-dir C:\SyscallTables\binaries-x64
sstool build --scg scg64.exe --bin-dir C:\SyscallTables\binaries-x64 --tables-dir C:\SyscallTables\tables\x64-w11 --arch-filter x64 --dry-run
```

Review the report, then run the build command without `--dry-run`.

### ARM64

```cmd
sstool fetch --list --arch arm64 --kinds ntos win32k ium
sstool fetch --winver 11-24H2 11-25H2 --arch arm64 --kinds ntos win32k ium --bin-dir C:\SyscallTables\binaries-arm64
sstool build --scg scg64.exe --bin-dir C:\SyscallTables\binaries-arm64 --tables-dir C:\SyscallTables\tables\arm64-w11 --arch-filter arm64 --dry-run
```

scg reads DLLs as data, so its x86-32 and x64 builds can process ARM64 files. Check the report before writing tables.

IDs and availability can change; use `--list` for the index being used. If an index location moves, supply its template using `--index-url`.

## 6. Insider workflow

List Insider update build IDs for both architectures:

```cmd
sstool fetch --list --insider --arch x64 arm64 --kinds ntos win32k ium
```

Choose an ID from the output, then fetch the desired architecture:

```cmd
sstool fetch --insider --winver 26220.8575 --arch arm64 --kinds ntos win32k ium --bin-dir C:\SyscallTables\binaries-insider-arm64
sstool build --scg scg64.exe --bin-dir C:\SyscallTables\binaries-insider-arm64 --tables-dir C:\SyscallTables\tables\insider-arm64 --arch-filter arm64 --dry-run
```

`26220.8575` is an example, not a guarantee of current availability. An update can contain a binary whose file version belongs to another build; the binary's version determines the folder and table name.

Keep Insider and release binaries and tables separate if you do not want them combined. Check warnings for each requested architecture and kind: an update may not have a downloadable file for all of them.

## 7. scg reference

```text
scg.exe <filename> [-v]
scg64.exe <filename> [-v]
```

`scg.exe` is the x86-32 build; `scg64.exe` is the x64 build. Choose an executable supported by the host. Both inspect target DLLs as data, so their executable architecture does not have to match the target architecture.

scg identifies `ntdll.dll`, `win32u.dll` and `iumdll.dll` using DLL version information. It reads supported x86, x64 and ARM64 PE files as data.

- Table lines go to **stdout**, as `name<TAB>id`.
- Diagnostics and the summary go to **stderr**.
- `-v` additionally reports skipped exports and forwarders.
- For ntdll, scg examines `Zw` exports and writes their names with the `Nt` prefix. For win32u it examines `Nt` exports; for iumdll it examines `Iu` exports.

Run scg directly when investigating a rejected binary:

```cmd
scg64.exe C:\SyscallTables\binaries-insider-arm64\arm64\29712.1013\win32u.dll -v > C:\SyscallTables\win32k.txt 2> C:\SyscallTables\scg-errors.txt
echo %ERRORLEVEL%
```

Check the exit code **before using the table**. Exit code `3` means output was produced but at least one candidate could not be classified; the table may be incomplete.

### scg classifications

- **Resolved:** a syscall ID was extracted and written to stdout.
- **Placeholder:** a recognized export without a syscall number; it is omitted from the table.
- **Known non-syscall:** an explicitly recognized user-mode export; it is omitted when it does not resolve as a syscall.
- **Unresolved:** scg could not classify the export safely.

The updated ARM64 analysis recognizes the reported zero-argument direct tail call when its target is a verified import thunk for `RaiseFailFastException`. It does not depend on the export name or RVA. Normal syscall detection is checked first; other direct branches remain unresolved.

`sstool build` reports placeholder names from scg's diagnostics. For a rejected result, its report includes only limited diagnostic text; run scg directly to capture the full `bytes=` lines.

## 8. Reading the build report

- **NEW / WOULD ADD:** no table existed for that build.
- **unchanged:** names and IDs match the existing table.
- **UPDATED / WOULD UPDATE:** added, removed and shifted entries; `order_ok=False` means surviving names changed relative order.
- **KEPT existing:** the new table has fewer entries and `--allow-shrink` was not supplied.
- **placeholders:** recognized exports without syscall numbers; omitted from the table.
- **known non-syscalls:** recognized user-mode exports omitted from the table.
- **id gaps:** missing IDs between the lowest and highest ID.
- **REJECTED:** scg failed or its table output did not pass validation.

Skipped files are reported separately during scanning.

## 9. Exit codes and troubleshooting

| Tool | Code | Meaning |
| --- | --- | --- |
| `sstool fetch` | 0 | No reported problems |
| `sstool fetch` | 1 | An index, requested ID/kind/architecture, or build could not be satisfied |
| `sstool fetch` | 2 | Command or other error |
| `sstool build` | 0 | Completed without skipped or rejected files |
| `sstool build` | 1 | At least one file was skipped or rejected |
| `sstool build` | 2 | Command or other error |
| `sstool build` | 3 | At least one sstc command failed |
| `scg` | 0 | Candidates classified successfully |
| `scg` | 1 | Usage |
| `scg` | 2 | Fatal error |
| `scg` | 3 | Partial table: unresolved exports |

`sstc` failures take precedence over the build's skipped/rejected status. Scan skips are counted before `--arch-filter` is applied.

- **`no downloadable files for ...`**: check the ID, architecture and kind with the corresponding `fetch --list`, including `--insider` when applicable.
- **`unusable ... 404`**: that candidate is unavailable on the symbol server; sstool tries another candidate.
- **`no ... index found`**: check the reported URL errors or provide `--index-url`.
- **`files of several architectures found`**: use `--arch-filter x64` or `--arch-filter arm64`.
- **`invalid existing table`**: repair or replace the malformed table before rebuilding.
- **scg exit code 3**: run scg directly and inspect its unresolved-export diagnostics.
- **sstc did not run**: check for `dry run`, `no tables changed`, or an sstc command failure.

## 10. sstc reference

```text
sstc [options]
```

sstc reads one table type per run and combines its `*.txt` files into a table with one column per build. Output is written to the **current directory**, replacing a file with the same name.

- `-d`, `--dir <path>`: directory containing the type folders; default `tables`.
- `-h`, `--html`: HTML output.
- `-c`, `--csv`: CSV output.
- `-j`, `--json`: JSON output.
- No format option: Markdown.
- No type option: `ntos`.
- `-w`, `--win32k`: `win32k`.
- `-ium`, `--ium`: `ium`.
- `--validate`: validate without generating output.
- `-v`, `--verbose`: processing details.
- `--help`, `-?`, `/?`: help. `-h` means HTML.

Type and format options are mutually exclusive within their respective groups. Output names are `syscalls.<ext>`, `w32ksyscalls.<ext>` and `iumsyscalls.<ext>`.

Example:

```cmd
cd /d C:\SyscallTables\output\x64-w11
sstc.exe --html -v -d C:\SyscallTables\tables\x64-w11
sstc.exe --html -v -w -d C:\SyscallTables\tables\x64-w11
sstc.exe --html -v --ium -d C:\SyscallTables\tables\x64-w11
```

Use separate output directories for different architectures to avoid overwriting composed results. To run these through sstool, supply each full command with `--sstc`; add `--sstc-always` if the tables were already written in a previous run.

For example, from the output directory created in section 5:

```cmd
cd /d C:\SyscallTables\output\x64-w11
sstool build --scg C:\SyscallTables\scg64.exe --bin-dir C:\SyscallTables\binaries-x64 --tables-dir C:\SyscallTables\tables\x64-w11 --arch-filter x64 --sstc "sstc.exe --html -v -d C:\SyscallTables\tables\x64-w11" "sstc.exe --html -v -w -d C:\SyscallTables\tables\x64-w11" "sstc.exe --html -v --ium -d C:\SyscallTables\tables\x64-w11" --sstc-always
echo %ERRORLEVEL%
```

The commands run even if a different binary was rejected; check the build report and exit code before relying on the composed output.

sstc exit codes: `0` success, `1` no arguments, `2` invalid options, `3` no table files, `4` directory access error, `5` processing error, `6` output error, and `7` validation problems.

## 11. Windows 10

Use release IDs shown by `fetch --list` and separate directories:

```cmd
sstool fetch --winver 1709 1803 1809 1903 1909 2004 20H2 21H2 22H2 --arch arm64 --bin-dir C:\SyscallTables\binaries-arm64-w10
sstool build --scg scg64.exe --bin-dir C:\SyscallTables\binaries-arm64-w10 --arch-filter arm64 --tables-dir C:\SyscallTables\tables\arm64-w10
```

```cmd
sstool fetch --winver 1507 1511 1607 1703 1709 1803 1809 1903 1909 2004 20H2 21H1 21H2 22H2 --arch x64 --bin-dir C:\SyscallTables\binaries-x64-w10
sstool build --scg scg64.exe --bin-dir C:\SyscallTables\binaries-x64-w10 --arch-filter x64 --tables-dir C:\SyscallTables\tables\x64-w10
```