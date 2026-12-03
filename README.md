# Syscall Tables
[![Visitors](https://api.visitorbadge.io/api/visitors?path=https%3A%2F%2Fgithub.com%2Fhfiref0x%2FSyscallTables&countColor=%23263759&style=flat)](https://visitorbadge.io/status?path=https%3A%2F%2Fgithub.com%2Fhfiref0x%2FSyscallTables)

# Combined Windows Syscall Tables

This repository contains combined Windows syscall tables for **X86-64** and **ARM64** architectures, covering `ntoskrnl`, `win32k`, and IUM service tables across various Windows builds.

---

## X86-64 Architecture

### Ntoskrnl Service Tables
**Supported Builds:**
- **Windows XP 64 / Server 2003**: 2003 SP2 build 3790 *(share same build)*
- **Windows Vista**: RTM build 6000, SP2 build 6002 *(identical to 6001)*
- **Windows 7**: SP1 build 7601 *(identical to 7600)*
- **Windows 8 / 8.1**: RTM build 9200, 8.1 build 9600
- **Windows 10**: 
  - TH1 (10240), TH2 (10586), RS1 (14393), RS2 (15063), RS3 (16299), RS4 (17134), RS5 (17763)
  - 19H1 (18362) *(19H2 18363 is an Enablement Package of 18362)*
  - 2004 (19041) *(20H2–22H2: 19042, 19043, 19044, 19045 are Enablement Packages of 19041)*
- **Windows Server**: Server 2022 build 20348
- **Windows 11**: 
  - 21H2 (22000), 22H2 (22621) *(23H2 22631 is an Enablement Package of 22621)*
  - 24H2 (26100) *(25H2–26H2: 26200, 26300 are Enablement Packages of 26100)*
  - 26H1 (28000), 27H2 (29695)

**Locations & Online Views:**
| OS Family | Directory Path | Online View |
| :--- | :--- | :--- |
| **NT6+** (Vista / 7 / 8 / 8.1 + XP x64 bonus) | `data\Composition\X86_64\NT6\ntos` | [NT6 Syscalls](https://hfiref0x.github.io/sctables/X86_64/NT6_syscalls.html) |
| **NT10** (Windows 10) | `data\Composition\X86_64\NT10\ntos` | [NT10 Syscalls](https://hfiref0x.github.io/sctables/X86_64/NT10_syscalls.html) |
| **W11** (Windows 11) | `data\Composition\X86_64\W11\ntos` | [W11 Syscalls](https://hfiref0x.github.io/sctables/X86_64/W11_syscalls.html) |

---

### Win32k Service Tables
**Supported Builds:**
- **Windows Vista**: RTM build 6000
- **Windows 7**: SP1 build 7601
- **Windows 8 / 8.1**: RTM build 9200, 8.1 build 9600
- **Windows 10**: TH1 (10240), TH2 (10586), RS1 (14393), RS2 (15063), RS3 (16299), RS4 (17134), RS5 (17763), 19H1 (18362), 2004 (19041) *(with Enablement Packages up to 22H2)*
- **Windows Server**: Server 2022 build 20348
- **Windows 11**: 21H2 (22000), 22H2 (22621), 24H2 (26100), 26H1 (28000), 27H2 (29695)

**Locations & Online Views:**
| OS Family | Directory Path | Online View |
| :--- | :--- | :--- |
| **NT6+** (Vista / 7 / 8 / 8.1) | `data\Composition\X86_64\NT6\win32k` | [NT6 Win32k](https://hfiref0x.github.io/sctables/X86_64/NT6_w32ksyscalls.html) |
| **NT10** (Windows 10) | `data\Composition\X86_64\NT10\win32k` | [NT10 Win32k](https://hfiref0x.github.io/sctables/X86_64/NT10_w32ksyscalls.html) |
| **W11** (Windows 11) | `data\Composition\X86_64\W11\win32k` | [W11 Win32k](https://hfiref0x.github.io/sctables/X86_64/W11_w32ksyscalls.html) |

---

### IUM Service Tables
**Supported Builds:**
- **Windows 10**: TH1 (10240) through 20H1 (19041) *(19042–19045 are identical to 19041)*
- **Windows 11**: 22H2 (22621), 24H2 (26100), 26H1 (28000)

**Locations & Online Views:**
| OS Family | Directory Path | Online View |
| :--- | :--- | :--- |
| **NT10** (Windows 10) | `data\Composition\X86_64\NT10\ium` | [NT10 IUM](https://hfiref0x.github.io/sctables/X86_64/NT10_iumsyscalls.html) |
| **W11** (Windows 11) | `data\Composition\X86_64\W11\ium` | [W11 IUM](https://hfiref0x.github.io/sctables/X86_64/W11_iumsyscalls.html) |

---

## ARM64 Architecture

### Ntoskrnl Service Tables
**Supported Builds:**
- **Windows 10**: RS3 (16299), RS4 (17134), 20H1 (19041) *(with Enablement Packages up to 22H2)*
- **Windows 11**: 23H2 (22631), 24H2 (26100), 26H1 (28000)

**Locations & Online Views:**
| OS Family | Directory Path | Online View |
| :--- | :--- | :--- |
| **NT10** (Windows 10) | `data\Composition\ARM64\NT10\ntos` | [NT10 Syscalls](https://hfiref0x.github.io/sctables/ARM64/NT10_syscalls.html) |
| **W11** (Windows 11) | `data\Composition\ARM64\W11\ntos` | [W11 Syscalls](https://hfiref0x.github.io/sctables/ARM64/W11_syscalls.html) |

---

### Win32k Service Tables
**Supported Builds:**
- **Windows 10**: RS3 (16299), RS4 (17134), 20H1 (19041) *(with Enablement Packages up to 22H2)*
- **Windows 11**: 21H2 (22000), 22H2 (22631), 24H2 (26100), 26H1 (28000)

**Locations & Online Views:**
| OS Family | Directory Path | Online View |
| :--- | :--- | :--- |
| **NT10** (Windows 10) | `data\Composition\ARM64\NT10\win32k` | [NT10 Win32k](https://hfiref0x.github.io/sctables/ARM64/NT10_w32ksyscalls.html) |
| **W11** (Windows 11) | `data\Composition\ARM64\W11\win32k` | [W11 Win32k](https://hfiref0x.github.io/sctables/ARM64/W11_w32ksyscalls.html) |

---

### IUM Service Tables
**Supported Builds:**
- **Windows 11**: 22H2 (22621), 24H2 (26100), 26H1 (28000)

**Locations & Online Views:**
| OS Family | Directory Path | Online View |
| :--- | :--- | :--- |
| **W11** (Windows 11) | `data\Composition\ARM64\W11\ium` | [W11 IUM](https://hfiref0x.github.io/sctables/ARM64/W11_iumsyscalls.html) |

---

## Usage

See the [manual](MANUAL.md) for system requirements and complete sstool, scg, and sstc workflows.

1. **Dump the syscall table list**: 
   - Use `scg` (or `scg64`) for `ntdll.dll` \ `win32u.dll` \ `iumdll.dll`.
2. **Place the output file**: Name the text file after the build number (e.g., `19041.txt`) and place it inside the target directory:
   - Use the `ntos` subdirectory for `ntdll.dll` tables.
   - Use the `win32k` subdirectory for `win32u.dll` tables.
   - Use the `ium` subdirectory for `iumdll.dll` tables.
3. **Generate the combined table**: Use `sstc.exe` to run the composer.
   - By default, `sstc` reads from the `Tables` directory and outputs a Markdown table.
   - Use `-h` to generate an HTML output file instead.
   - Use `-w` to generate a combined `win32k` syscall table.
   - Use `-d "DirectoryName"` to specify a custom target directory *(it must contain `ntos` and/or `win32k/ium` subfolders)*.

### Run Examples
```cmd
:: Dump ntoskrnl syscall table for build 19041
scg64.exe c:\windows\system32\ntdll.dll > ntos_19041.txt

:: Dump win32u syscall table
scg64.exe c:\windows\system32\win32u.dll > win32k_19041.txt

:: Generate win32k combined table (Markdown)
sstc -w

:: Generate HTML output for default directory
sstc -h

:: Generate HTML output from a specific directory (e.g., "OnlyW10")
sstc -h -d OnlyW10

:: Generate HTML output for win32k combined table
sstc -h -w
```
## Third-Party Dependencies

This project utilizes the following third-party library:
- [Zydis](https://github.com/zyantific/zydis) – A fast and lightweight x86/x86-64 disassembler and code generation library.

---

## Build Instructions

### Composer (`sstc`)
- **Language**: C#
- **Requirements**: Microsoft Visual Studio 2022 or higher (2026 recommended) and .NET 10 or higher.

### Local pipeline for SyscallTables (`sstool`)
- **Language**: C#
- **Requirements**: Microsoft Visual Studio 2022 or higher (2026 recommended) and .NET 10 or higher.

### Syscall Generator (`scg` )
- **Language**: C
- **Requirements**: Microsoft Visual Studio 2022 with Windows SDK 19041 or higher installed (2026 and the latest SDK recommended).

---

# Authors

- scg (c) 2018 - 2026 SyscallTables Project
- sstComposer (c) 2016 - 2026 SyscallTables Project
- sstool (c) 2025 - 2026 SyscallTables Project

Original scg (c) 2011 gr8
