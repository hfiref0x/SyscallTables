/*******************************************************************************
*
*  (C) COPYRIGHT AUTHORS, 2018 - 2026
*
*  TITLE:       MAIN.C
*
*  VERSION:     1.51
*
*  DATE:        02 Dec 2026
*
*  Ntdll/Win32u/Iumdll Syscall dumper
*  Based on gr8 scg project
*
* THIS CODE AND INFORMATION IS PROVIDED "AS IS" WITHOUT WARRANTY OF
* ANY KIND, EITHER EXPRESSED OR IMPLIED, INCLUDING BUT NOT LIMITED
* TO THE IMPLIED WARRANTIES OF MERCHANTABILITY AND/OR FITNESS FOR A
* PARTICULAR PURPOSE.
*
*******************************************************************************/

#if !defined UNICODE
#error ANSI build is not supported
#endif

#include <Windows.h>
#include <stdio.h>
#include <strsafe.h>
#include "minirtl\cmdline.h"
#include "minirtl\minirtl.h"

#include <Zydis.h>

#pragma comment(lib, "version.lib")

//
// Exit codes.
//
// 0 - table produced, every candidate export resolved.
// 1 - usage.
// 2 - fatal: unknown dll, unreadable/corrupted image, no exports; stdout is empty.
// 3 - table produced but some candidate exports could not be resolved,
//     treat the result as suspicious (see stderr).
//
#define SCG_EXIT_OK         0
#define SCG_EXIT_USAGE      1
#define SCG_EXIT_FATAL      2
#define SCG_EXIT_PARTIAL    3

#define SCG_MAX_IMAGE_SIZE  (256 * 1024 * 1024)
#define SCG_MAX_NAMES       100000
#define SCG_STUB_WINDOW     32

#define SCG_ARM64_SVC_MASK  0xFFE0001F
#define SCG_ARM64_SVC_OPC   0xD4000001

#define SCG_ARM64_STUB_WORDS 32         // instructions inspected in a non-syscall ARM64 body
#define SCG_ARM64_RET       0xD65F03C0

typedef enum tagScgDllType {
    ScgNtDll = 0,
    ScgWin32u,
    ScgIumDll,
    ScgUnknown
} ScgDllType;

typedef struct _LANGANDCODEPAGE {
    WORD wLanguage;
    WORD wCodePage;
} LANGANDCODEPAGE, * LPTRANSLATE;

typedef struct _SCG_IMAGE {
    PBYTE Base;                         // flat view of the file
    SIZE_T Size;
    WORD Machine;
    WORD NumberOfSections;
    PIMAGE_SECTION_HEADER Sections;
    ULONG ExportRva;
    ULONG ExportSize;
    ULONG ImportRva;
    ULONG ImportSize;
} SCG_IMAGE, * PSCG_IMAGE;

//
// Result of stub analysis.
//
// StubResolved    - syscall number extracted.
// StubPlaceholder - a recognized body without a syscall number, such as a removed win32u
//                   export reduced to a RaiseFailFastException stub.
// StubUnresolved  - anything else: decode failure, number without kernel transition,
//                   unexpected shape.
//
// StubKnownNonSyscall - user-mode pseudo-syscalls such as ntdll!NtQuerySystemTime.
//
typedef enum _SCG_STUB_STATUS {
    StubResolved = 0,
    StubPlaceholder,
    StubUnresolved,
    StubKnownNonSyscall
} SCG_STUB_STATUS;

#define SCG_MAX_PLACEHOLDER_RVA 64

typedef struct _SCG_STATS {
    ULONG Exports;                      // named exports
    ULONG Skipped;                      // prefix mismatch
    ULONG Forwarded;                    // forwarders with matching prefix
    ULONG Candidates;                   // matching prefix, not forwarded
    ULONG Resolved;
    ULONG Placeholders;                 // exports without syscall number, see StubPlaceholder
    ULONG KnownNonSyscall;              // exports from g_KnownNonSyscalls that did not resolve
    ULONG Unresolved;
    ULONG PlaceholderRvaCount;          // distinct placeholder stubs (capped)
    ULONG PlaceholderRva[SCG_MAX_PLACEHOLDER_RVA];
} SCG_STATS, * PSCG_STATS;

#ifndef RtlOffsetToPointer
#define RtlOffsetToPointer(Base, Offset)  ((PCHAR)( ((PCHAR)(Base)) + ((ULONG_PTR)(Offset))))
#endif

/*
* MapInputFileFlat
*
* Purpose:
*
* Map input file as raw data (not as image) so the host architecture does not matter.
*
*/
BOOLEAN MapInputFileFlat(
    _In_ LPCWSTR lpFileName,
    _Out_ PBYTE* Base,
    _Out_ PSIZE_T Size
)
{
    HANDLE hFile, hMapping;
    PVOID pvBase = NULL;
    LARGE_INTEGER fileSize;

    *Base = NULL;
    *Size = 0;

    hFile = CreateFile(lpFileName,
        GENERIC_READ,
        FILE_SHARE_READ |
        FILE_SHARE_WRITE |
        FILE_SHARE_DELETE,
        NULL,
        OPEN_EXISTING,
        0,
        NULL);

    if (hFile == INVALID_HANDLE_VALUE)
        return FALSE;

    if (GetFileSizeEx(hFile, &fileSize) &&
        fileSize.QuadPart >= (LONGLONG)sizeof(IMAGE_DOS_HEADER) &&
        fileSize.QuadPart <= (LONGLONG)SCG_MAX_IMAGE_SIZE)
    {
        hMapping = CreateFileMapping(hFile,
            NULL,
            PAGE_READONLY,
            0,
            0,
            NULL);

        if (hMapping != NULL) {

            pvBase = MapViewOfFile(hMapping,
                FILE_MAP_READ, 0, 0, 0);

            CloseHandle(hMapping);
        }
    }

    CloseHandle(hFile);

    if (pvBase == NULL)
        return FALSE;

    *Base = (PBYTE)pvBase;
    *Size = (SIZE_T)fileSize.QuadPart;
    return TRUE;
}

/*
* InitImage
*
* Purpose:
*
* Validate PE headers and fill SCG_IMAGE.
*
*/
BOOLEAN InitImage(
    _In_ PBYTE Base,
    _In_ SIZE_T Size,
    _Out_ PSCG_IMAGE Image
)
{
    PIMAGE_DOS_HEADER dosHeader = (PIMAGE_DOS_HEADER)Base;
    PIMAGE_FILE_HEADER fileHeader;
    PIMAGE_DATA_DIRECTORY exportDir;
    ULONGLONG ntOffset, optOffset, secOffset, dirOffset;
    ULONG numberOfRvaAndSizes;
    WORD magic, optSize;
    BOOLEAN is64;

    RtlSecureZeroMemory(Image, sizeof(SCG_IMAGE));

    if (dosHeader->e_magic != IMAGE_DOS_SIGNATURE || dosHeader->e_lfanew <= 0)
        return FALSE;

    ntOffset = (ULONGLONG)dosHeader->e_lfanew;
    if (ntOffset + sizeof(DWORD) + sizeof(IMAGE_FILE_HEADER) > Size)
        return FALSE;

    if (*(DWORD*)(Base + ntOffset) != IMAGE_NT_SIGNATURE)
        return FALSE;

    fileHeader = (PIMAGE_FILE_HEADER)(Base + ntOffset + sizeof(DWORD));
    optOffset = ntOffset + sizeof(DWORD) + sizeof(IMAGE_FILE_HEADER);
    optSize = fileHeader->SizeOfOptionalHeader;

    if (optSize < sizeof(WORD) || optOffset + optSize > Size)
        return FALSE;

    magic = *(WORD*)(Base + optOffset);

    switch (fileHeader->Machine) {
    case IMAGE_FILE_MACHINE_I386:
        is64 = FALSE;
        if (magic != IMAGE_NT_OPTIONAL_HDR32_MAGIC)
            return FALSE;
        break;
    case IMAGE_FILE_MACHINE_AMD64:
    case IMAGE_FILE_MACHINE_ARM64:
        is64 = TRUE;
        if (magic != IMAGE_NT_OPTIONAL_HDR64_MAGIC)
            return FALSE;
        break;
    default:
        fprintf_s(stderr, "scg: unexpected image machine type %04lx\n", (ULONG)fileHeader->Machine);
        return FALSE;
    }

    //
    // Locate export data directory, must be inside optional header.
    //
    if (is64) {
        if (optSize < FIELD_OFFSET(IMAGE_OPTIONAL_HEADER64, DataDirectory) + sizeof(IMAGE_DATA_DIRECTORY))
            return FALSE;
        numberOfRvaAndSizes = ((PIMAGE_OPTIONAL_HEADER64)(Base + optOffset))->NumberOfRvaAndSizes;
        dirOffset = optOffset + FIELD_OFFSET(IMAGE_OPTIONAL_HEADER64, DataDirectory);
    }
    else {
        if (optSize < FIELD_OFFSET(IMAGE_OPTIONAL_HEADER32, DataDirectory) + sizeof(IMAGE_DATA_DIRECTORY))
            return FALSE;
        numberOfRvaAndSizes = ((PIMAGE_OPTIONAL_HEADER32)(Base + optOffset))->NumberOfRvaAndSizes;
        dirOffset = optOffset + FIELD_OFFSET(IMAGE_OPTIONAL_HEADER32, DataDirectory);
    }

    if (numberOfRvaAndSizes < 1)
        return FALSE;

    exportDir = (PIMAGE_DATA_DIRECTORY)(Base + dirOffset);

    //
    // Section table.
    //
    secOffset = optOffset + optSize;
    if (secOffset + (ULONGLONG)fileHeader->NumberOfSections * sizeof(IMAGE_SECTION_HEADER) > Size)
        return FALSE;

    Image->Base = Base;
    Image->Size = Size;
    Image->Machine = fileHeader->Machine;
    Image->NumberOfSections = fileHeader->NumberOfSections;
    Image->Sections = (PIMAGE_SECTION_HEADER)(Base + secOffset);
    Image->ExportRva = exportDir->VirtualAddress;
    Image->ExportSize = exportDir->Size;

    if (numberOfRvaAndSizes > IMAGE_DIRECTORY_ENTRY_IMPORT &&
        dirOffset + 2 * sizeof(IMAGE_DATA_DIRECTORY) <= optOffset + optSize)
    {
        Image->ImportRva = exportDir[IMAGE_DIRECTORY_ENTRY_IMPORT].VirtualAddress;
        Image->ImportSize = exportDir[IMAGE_DIRECTORY_ENTRY_IMPORT].Size;
    }

    return (Image->ExportRva != 0 && Image->ExportSize >= sizeof(IMAGE_EXPORT_DIRECTORY));
}

/*
* RvaToPtr
*
* Purpose:
*
* Convert RVA to pointer inside flat file view.
* Available receives number of valid bytes from returned pointer to the end of section raw data.
*
*/
PBYTE RvaToPtr(
    _In_ PSCG_IMAGE Image,
    _In_ ULONG Rva,
    _Out_opt_ PSIZE_T Available
)
{
    WORD i;
    ULONG limit, delta;
    ULONGLONG offset;
    SIZE_T avail;
    PIMAGE_SECTION_HEADER sec;

    if (Available)
        *Available = 0;

    for (i = 0; i < Image->NumberOfSections; i++) {

        sec = &Image->Sections[i];

        limit = sec->SizeOfRawData;
        if (sec->Misc.VirtualSize != 0 && sec->Misc.VirtualSize < limit)
            limit = sec->Misc.VirtualSize;

        if (Rva >= sec->VirtualAddress && (Rva - sec->VirtualAddress) < limit) {

            delta = Rva - sec->VirtualAddress;
            offset = (ULONGLONG)sec->PointerToRawData + delta;

            if (offset >= Image->Size)
                return NULL;

            avail = (SIZE_T)(limit - delta);
            if (avail > Image->Size - (SIZE_T)offset)
                avail = Image->Size - (SIZE_T)offset;

            if (Available)
                *Available = avail;

            return Image->Base + (SIZE_T)offset;
        }
    }

    return NULL;
}

/*
* RvaToPtrChecked
*
* Purpose:
*
* Same as RvaToPtr but requires at least Length valid bytes.
*
*/
PBYTE RvaToPtrChecked(
    _In_ PSCG_IMAGE Image,
    _In_ ULONG Rva,
    _In_ SIZE_T Length
)
{
    SIZE_T available;
    PBYTE ptr = RvaToPtr(Image, Rva, &available);

    if (ptr == NULL || available < Length)
        return NULL;

    return ptr;
}

/*
* GetStringAtRva
*
* Purpose:
*
* Return zero terminated ANSI string at RVA or NULL if it is not terminated in bounds.
*
*/
LPCSTR GetStringAtRva(
    _In_ PSCG_IMAGE Image,
    _In_ ULONG Rva
)
{
    SIZE_T available, i;
    PCHAR p = (PCHAR)RvaToPtr(Image, Rva, &available);

    if (p == NULL)
        return NULL;

    if (available > MAX_PATH)
        available = MAX_PATH;

    for (i = 0; i < available; i++) {
        if (p[i] == 0)
            return p;
    }

    return NULL;
}

/*
* IsNamedArm64Import
*
* Purpose:
*
* Check whether an ARM64 import address table slot names the requested function.
*
*/
BOOLEAN IsNamedArm64Import(
    _In_ PSCG_IMAGE Image,
    _In_ ULONG SlotRva,
    _In_ LPCSTR Name
)
{
    ULONG i, j, offset, lookupRva;
    ULONGLONG descriptorRva, lookupOffset, nameRva;
    IMAGE_THUNK_DATA64 thunk;
    PIMAGE_IMPORT_DESCRIPTOR descriptor;
    PBYTE ptr;
    LPCSTR importName;

    if (Image->ImportRva == 0 || Image->ImportSize < sizeof(IMAGE_IMPORT_DESCRIPTOR))
        return FALSE;

    for (i = 0; i < Image->ImportSize / sizeof(IMAGE_IMPORT_DESCRIPTOR); i++) {

        descriptorRva = (ULONGLONG)Image->ImportRva + (ULONGLONG)i * sizeof(IMAGE_IMPORT_DESCRIPTOR);
        if (descriptorRva > ULONG_MAX)
            return FALSE;

        descriptor = (PIMAGE_IMPORT_DESCRIPTOR)RvaToPtrChecked(Image,
            (ULONG)descriptorRva, sizeof(IMAGE_IMPORT_DESCRIPTOR));
        if (descriptor == NULL)
            return FALSE;

        if (descriptor->OriginalFirstThunk == 0 && descriptor->FirstThunk == 0)
            break;

        if (descriptor->OriginalFirstThunk == 0 || descriptor->FirstThunk == 0 ||
            SlotRva < descriptor->FirstThunk)
        {
            continue;
        }

        offset = SlotRva - descriptor->FirstThunk;
        if (offset % sizeof(IMAGE_THUNK_DATA64) != 0 ||
            offset / sizeof(IMAGE_THUNK_DATA64) >= SCG_MAX_NAMES ||
            RvaToPtrChecked(Image, SlotRva, sizeof(IMAGE_THUNK_DATA64)) == NULL)
        {
            continue;
        }

        lookupOffset = (ULONGLONG)descriptor->OriginalFirstThunk + offset;
        if (lookupOffset > ULONG_MAX)
            continue;

        RtlSecureZeroMemory(&thunk, sizeof(thunk));

        for (j = 0; j <= offset / sizeof(IMAGE_THUNK_DATA64); j++) {
            lookupRva = descriptor->OriginalFirstThunk + j * sizeof(IMAGE_THUNK_DATA64);
            ptr = RvaToPtrChecked(Image, lookupRva, sizeof(thunk));
            if (ptr == NULL)
                break;
            RtlCopyMemory(&thunk, ptr, sizeof(thunk));
            if (thunk.u1.AddressOfData == 0)
                break;
        }

        if (j <= offset / sizeof(IMAGE_THUNK_DATA64) ||
            IMAGE_SNAP_BY_ORDINAL64(thunk.u1.Ordinal))
        {
            continue;
        }

        if (thunk.u1.AddressOfData > ULONG_MAX - sizeof(WORD))
            continue;

        nameRva = thunk.u1.AddressOfData + sizeof(WORD);
        importName = GetStringAtRva(Image, (ULONG)nameRva);
        if (importName != NULL && strcmp(importName, Name) == 0)
            return TRUE;
    }

    return FALSE;
}

/*
* IsArm64FailFastThunk
*
* Purpose:
*
* Verify an ARM64 import thunk targets RaiseFailFastException.
*
*/
BOOLEAN IsArm64FailFastThunk(
    _In_ PSCG_IMAGE Image,
    _In_ ULONG ThunkRva
)
{
    PBYTE ptr;
    DWORD instructions[3], immediate;
    LONGLONG pageDelta, slotRva;

    ptr = RvaToPtrChecked(Image, ThunkRva, sizeof(instructions));
    if (ptr == NULL)
        return FALSE;

    RtlCopyMemory(instructions, ptr, sizeof(instructions));

    // ADRP X16, page; LDR X16, [X16, #offset]; BR X16.
    if ((instructions[0] & 0x9f00001f) != 0x90000010 ||
        (instructions[1] & 0xffc003ff) != 0xf9400210 ||
        instructions[2] != 0xd61f0200)
    {
        return FALSE;
    }

    immediate = ((instructions[0] >> 29) & 3) | (((instructions[0] >> 5) & 0x7ffff) << 2);
    pageDelta = immediate;
    if (immediate & 0x100000)
        pageDelta -= 0x200000;

    slotRva = ((LONGLONG)ThunkRva & ~0xfffLL) + pageDelta * 4096 +
        ((instructions[1] >> 10) & 0xfff) * 8;
    if (slotRva < 0 || slotRva > ULONG_MAX)
        return FALSE;

    return IsNamedArm64Import(Image, (ULONG)slotRva, "RaiseFailFastException");
}

/*
* IsArm64FailFastTailCall
*
* Purpose:
*
* Recognize a zero-argument fast-fail placeholder with a verified direct branch target.
*
*/
BOOLEAN IsArm64FailFastTailCall(
    _In_ PSCG_IMAGE Image,
    _In_ ULONG FunctionRva,
    _In_ PBYTE Code,
    _In_ SIZE_T Available
)
{
    DWORD instructions[4], immediate;
    LONGLONG displacement, targetRva;

    if (Available < sizeof(instructions))
        return FALSE;

    RtlCopyMemory(instructions, Code, sizeof(instructions));
    if (instructions[0] != 0x52800002 ||
        instructions[1] != 0xd2800001 ||
        instructions[2] != 0xd2800000 ||
        (instructions[3] & 0xfc000000) != 0x14000000)
    {
        return FALSE;
    }

    immediate = instructions[3] & 0x03ffffff;
    displacement = immediate;
    if (immediate & 0x02000000)
        displacement -= 0x04000000;

    targetRva = (LONGLONG)FunctionRva + (LONGLONG)(3 * sizeof(DWORD)) + displacement * 4;
    if (targetRva < 0 || targetRva > ULONG_MAX || (targetRva & 3) != 0)
        return FALSE;

    return IsArm64FailFastThunk(Image, (ULONG)targetRva);
}

/*
* GetDllType
*
* Purpose:
*
* Parse dll version and check it against known values to determine dll type.
*
*/
ScgDllType GetDllType(
    _In_ LPCWSTR lpFileName)
{
    DWORD dwSize;
    DWORD dwHandle;
    PVOID vinfo = NULL;
    LPTRANSLATE lpTranslate = NULL;
    LPWSTR lpOriginalFileName;
    WCHAR szKey[100 + 1];

    ScgDllType dllType = ScgUnknown;

    dwSize = GetFileVersionInfoSize(lpFileName, &dwHandle);
    if (dwSize) {
        vinfo = LocalAlloc(LMEM_ZEROINIT, (SIZE_T)dwSize);
        if (vinfo) {
            if (GetFileVersionInfo(lpFileName, 0, dwSize, vinfo)) {

                dwSize = 0;
                if (VerQueryValue(vinfo,
                    L"\\VarFileInfo\\Translation",
                    (LPVOID*)&lpTranslate,
                    (PUINT)&dwSize))
                {
                    RtlFillMemory(&szKey, sizeof(szKey), 0);

                    StringCchPrintf(szKey,
                        RTL_NUMBER_OF(szKey),
                        TEXT("\\StringFileInfo\\%04x%04x\\InternalName"),
                        lpTranslate[0].wLanguage,
                        lpTranslate[0].wCodePage);

                    if (VerQueryValue(vinfo, szKey, (LPVOID*)&lpOriginalFileName, (PUINT)&dwSize)) {

                        if (_strcmpi(lpOriginalFileName, L"IumDll.dll") == 0) {
                            dllType = ScgIumDll;
                        }
                        else if (_strcmpi(lpOriginalFileName, L"Ntdll.dll") == 0) {
                            dllType = ScgNtDll;
                        }
                        else if (_strcmpi(lpOriginalFileName, L"win32u") == 0)
                        {
                            dllType = ScgWin32u;
                        }

                    }
                }
            }
            LocalFree(vinfo);
        }
    }

    return dllType;
}

/*
* ResolveStubX86X64
*
* Purpose:
*
* Extract syscall id from x86/x64 stub.
*
* Accepted shape: mov eax, imm32 ... (syscall | sysenter | int | call) before the first ret.
* A body that reaches ret without ever loading a syscall number is a placeholder.
*
*/
SCG_STUB_STATUS ResolveStubX86X64(
    _In_ PBYTE Code,
    _In_ SIZE_T Available,
    _In_ WORD MachineType,
    _Out_ PDWORD SyscallId
)
{
    ZydisMachineMode machineMode;
    ZydisDisassembledInstruction instruction;
    SIZE_T window = Available, offset = 0;
    BOOLEAN haveId = FALSE;
    DWORD sid = 0;

    if (window > SCG_STUB_WINDOW)
        window = SCG_STUB_WINDOW;

    machineMode = (MachineType == IMAGE_FILE_MACHINE_I386) ?
        ZYDIS_MACHINE_MODE_LEGACY_32 : ZYDIS_MACHINE_MODE_LONG_64;

    while (offset < window) {

        RtlSecureZeroMemory(&instruction, sizeof(instruction));

        if (!ZYAN_SUCCESS(ZydisDisassembleIntel(
            machineMode,
            (ZyanU64)(ULONG_PTR)(Code + offset),
            Code + offset,
            window - offset,
            &instruction)))
        {
            break;
        }

        if (!haveId) {
            //
            // mov eax, SyscallId
            //
            if (instruction.info.length == 5 &&
                instruction.info.mnemonic == ZYDIS_MNEMONIC_MOV &&
                instruction.info.operand_count == 2 &&
                instruction.operands[0].type == ZYDIS_OPERAND_TYPE_REGISTER &&
                instruction.operands[0].reg.value == ZYDIS_REGISTER_EAX &&
                instruction.operands[1].type == ZYDIS_OPERAND_TYPE_IMMEDIATE)
            {
                sid = (DWORD)instruction.operands[1].imm.value.u;
                haveId = TRUE;
            }
        }
        else {
            //
            // Transition to kernel (WOW64 and legacy x86 stubs use call).
            //
            switch (instruction.info.mnemonic) {
            case ZYDIS_MNEMONIC_SYSCALL:
            case ZYDIS_MNEMONIC_SYSENTER:
            case ZYDIS_MNEMONIC_INT:
            case ZYDIS_MNEMONIC_CALL:
                *SyscallId = sid;
                return StubResolved;
            default:
                break;
            }
        }

        //
        // Never decode past the end of the function: whatever follows (padding or the
        // next export) must not contribute a syscall number to this one.
        //
        switch (instruction.info.mnemonic) {

        case ZYDIS_MNEMONIC_RET:
            //
            // ret without a syscall number is a placeholder, ret after a number
            // but without a kernel transition is not a shape we know.
            //
            return haveId ? StubUnresolved : StubPlaceholder;

        case ZYDIS_MNEMONIC_JMP:
            //
            // Tail call through an import (jmp [rip+x]) ends placeholder stubs that jump to
            // RaiseFailFastException, a syscall stub never does that. Direct jumps are not
            // classified, a human has to look at them.
            //
            if (!haveId &&
                instruction.info.operand_count > 0 &&
                instruction.operands[0].type == ZYDIS_OPERAND_TYPE_MEMORY)
            {
                return StubPlaceholder;
            }
            return StubUnresolved;

        case ZYDIS_MNEMONIC_INT3:
        case ZYDIS_MNEMONIC_UD2:
        case ZYDIS_MNEMONIC_HLT:
            return StubUnresolved;

        default:
            break;
        }

        offset += instruction.info.length;
    }

    return StubUnresolved;
}

/*
* ResolveStubArm64
*
* Purpose:
*
* Extract syscall id from ARM64 stub (first instruction SVC #imm16) or classify the body as placeholder.
*
*/
SCG_STUB_STATUS ResolveStubArm64(
    _In_ PSCG_IMAGE Image,
    _In_ ULONG FunctionRva,
    _In_ PBYTE Code,
    _In_ SIZE_T Available,
    _Out_ PDWORD SyscallId
)
{
    DWORD value;
    SIZE_T i, count = Available / sizeof(DWORD);

    if (count > SCG_ARM64_STUB_WORDS)
        count = SCG_ARM64_STUB_WORDS;

    if (count == 0)
        return StubUnresolved;

    RtlCopyMemory(&value, Code, sizeof(value));

    //
    // A syscall stub starts with SVC #imm16.
    //
    if ((value & SCG_ARM64_SVC_MASK) == SCG_ARM64_SVC_OPC) {
        *SyscallId = (value >> 5) & 0xffff;
        return StubResolved;
    }

    if (IsArm64FailFastTailCall(Image, FunctionRva, Code, Available))
        return StubPlaceholder;

    //
    // Not a syscall stub. Follow the fixed-width instructions up to the end of the function and apply
    // the same rule as on x64: a body that ends without ever executing SVC is a placeholder
    // (fail-fast stub of a removed syscall: PACIBSP, STP, MOVs, BL RaiseFailFastException, LDP, AUTIBSP, RET).
    //
    for (i = 0; i < count; i++) {

        RtlCopyMemory(&value, Code + i * sizeof(DWORD), sizeof(value));

        //
        // SVC after other code is a shape we do not know.
        //
        if ((value & SCG_ARM64_SVC_MASK) == SCG_ARM64_SVC_OPC)
            return StubUnresolved;

        //
        // RET, RETAA, RETAB.
        //
        if (value == SCG_ARM64_RET || (value & 0xFFFFFBFF) == 0xD65F0BFF)
            return StubPlaceholder;

        //
        // BR Xn: tail call through a register (import thunk), the equivalent of jmp [mem] on x64.
        //
        if ((value & 0xFFFFFC1F) == 0xD61F0000)
            return StubPlaceholder;

        //
        // Other B imm26 tail calls are not classified; a human has to look at them.
        //
        if ((value & 0xFC000000) == 0x14000000)
            return StubUnresolved;

        //
        // BRK and UDF (also zero padding) mark the end of the function.
        //
        if ((value & 0xFFE0001F) == 0xD4200000 || (value >> 16) == 0)
            return StubUnresolved;
    }

    return StubUnresolved;
}

/*
* TrackPlaceholderRva
*
* Purpose:
*
* Remember distinct placeholder stub addresses, returns TRUE for a new one.
*
*/
BOOLEAN TrackPlaceholderRva(
    _Inout_ PSCG_STATS Stats,
    _In_ ULONG Rva
)
{
    ULONG i;

    for (i = 0; i < Stats->PlaceholderRvaCount; i++) {
        if (Stats->PlaceholderRva[i] == Rva)
            return FALSE;
    }

    if (Stats->PlaceholderRvaCount < SCG_MAX_PLACEHOLDER_RVA) {
        Stats->PlaceholderRva[Stats->PlaceholderRvaCount++] = Rva;
        return TRUE;
    }

    return FALSE;
}

//
// Exports that are known not to be syscalls in the given dll.
//
// ntdll!NtQuerySystemTime: user-mode pseudo-syscall in current Windows 11 builds, it reads
// KUSER_SHARED_DATA and the export is a plain jmp to RtlQuerySystemTime.
//
typedef struct _SCG_KNOWN_NON_SYSCALL {
    ScgDllType DllType;
    LPCSTR Name;
} SCG_KNOWN_NON_SYSCALL;

static const SCG_KNOWN_NON_SYSCALL g_KnownNonSyscalls[] = {
    { ScgNtDll, "ZwQuerySystemTime" }
};

/*
* IsKnownNonSyscall
*
* Purpose:
*
* Check export against the list of known user-mode pseudo-syscalls.
*
*/
BOOLEAN IsKnownNonSyscall(
    _In_ ScgDllType DllType,
    _In_ LPCSTR Name
)
{
    ULONG i;

    for (i = 0; i < RTL_NUMBER_OF(g_KnownNonSyscalls); i++) {
        if (g_KnownNonSyscalls[i].DllType == DllType &&
            strcmp(g_KnownNonSyscalls[i].Name, Name) == 0)
        {
            return TRUE;
        }
    }

    return FALSE;
}

/*
* HasTargetPrefix
*
* Purpose:
*
* Check if export name belongs to the set we are dumping for this dll type.
*
*/
BOOLEAN HasTargetPrefix(
    _In_ LPCSTR Name,
    _In_ ScgDllType DllType
)
{
    LPCSTR prefix;

    switch (DllType) {
    case ScgIumDll:
        prefix = "Iu";
        break;
    case ScgWin32u:
        prefix = "Nt";
        break;
    default:
        prefix = "Zw";
        break;
    }

    return (Name[0] == prefix[0] && Name[0] != 0 && Name[1] == prefix[1]);
}

/*
* ProcessExportEntry
*
* Purpose:
*
* Resolve single export and print "name<TAB>id" to stdout.
*
*/
VOID ProcessExportEntry(
    _In_ PSCG_IMAGE Image,
    _In_ ULONG FunctionRva,
    _In_ LPCSTR FunctionName,
    _In_ ScgDllType DllType,
    _In_ BOOLEAN Verbose,
    _Inout_ PSCG_STATS Stats
)
{
    SIZE_T available = 0, i, dumpLength;
    PBYTE ptrCode;
    DWORD sid = 0;
    SCG_STUB_STATUS status = StubUnresolved;
    CHAR nameBuffer[MAX_PATH];

    if (!HasTargetPrefix(FunctionName, DllType)) {
        Stats->Skipped += 1;
        if (Verbose)
            fprintf_s(stderr, "scg: skipped (prefix) %s\n", FunctionName);
        return;
    }

    //
    // Forwarder: RVA points inside export directory, there is no code there.
    //
    if (FunctionRva >= Image->ExportRva &&
        FunctionRva - Image->ExportRva < Image->ExportSize)
    {
        Stats->Forwarded += 1;
        if (Verbose)
            fprintf_s(stderr, "scg: skipped (forwarder) %s\n", FunctionName);
        return;
    }

    Stats->Candidates += 1;

    if (S_OK != StringCchCopyA(nameBuffer, MAX_PATH, FunctionName)) {
        Stats->Unresolved += 1;
        fprintf_s(stderr, "scg: bad function name\n");
        return;
    }

    ptrCode = RvaToPtr(Image, FunctionRva, &available);
    if (ptrCode != NULL) {

        switch (Image->Machine) {
        case IMAGE_FILE_MACHINE_I386:
        case IMAGE_FILE_MACHINE_AMD64:
            status = ResolveStubX86X64(ptrCode, available, Image->Machine, &sid);
            break;
        case IMAGE_FILE_MACHINE_ARM64:
            status = ResolveStubArm64(Image, FunctionRva, ptrCode, available, &sid);
            break;
        default:
            break;
        }
    }

    if (status != StubResolved && IsKnownNonSyscall(DllType, FunctionName))
        status = StubKnownNonSyscall;

    switch (status) {

    case StubResolved:

        if (DllType == ScgNtDll) {
            //
            // Hack for consistency.
            //
            nameBuffer[0] = 'N';
            nameBuffer[1] = 't';
        }
        printf_s("%s\t%lu\n", nameBuffer, sid);
        Stats->Resolved += 1;
        break;

    case StubPlaceholder:

        //
        // Export exists but has no syscall number (removed syscall). Several exports
        // usually share one stub, show its bytes once per distinct address.
        //
        Stats->Placeholders += 1;
        fprintf_s(stderr, "scg: placeholder %s rva=%08lx\n", FunctionName, FunctionRva);

        if (TrackPlaceholderRva(Stats, FunctionRva)) {
            dumpLength = (available < 16) ? available : 16;
            fprintf_s(stderr, "scg: new placeholder stub rva=%08lx bytes=", FunctionRva);
            for (i = 0; i < dumpLength; i++)
                fprintf_s(stderr, "%02X ", (ULONG)ptrCode[i]);
            fprintf_s(stderr, "\n");
        }
        break;

    case StubKnownNonSyscall:

        Stats->KnownNonSyscall += 1;
        fprintf_s(stderr, "scg: known non-syscall %s rva=%08lx\n", FunctionName, FunctionRva);
        break;

    default:

        Stats->Unresolved += 1;
        fprintf_s(stderr, "scg: syscall index for %s not found, rva=%08lx", FunctionName, FunctionRva);
        if (ptrCode != NULL) {
            dumpLength = (available < 16) ? available : 16;
            fprintf_s(stderr, " bytes=");
            for (i = 0; i < dumpLength; i++)
                fprintf_s(stderr, "%02X ", (ULONG)ptrCode[i]);
        }
        fprintf_s(stderr, "\n");
        break;
    }
}

/*
* ParseInputFile
*
* Purpose:
*
* Generate syscall list from given dll, returns SCG_EXIT_*.
*
*/
int ParseInputFile(
    _In_ LPCWSTR lpFileName,
    _In_ BOOLEAN Verbose)
{
    SCG_IMAGE image;
    SCG_STATS stats;
    PIMAGE_EXPORT_DIRECTORY exportDirectory;
    PULONG nameTable, functionTable;
    PUSHORT ordinalTable;
    PBYTE base = NULL;
    SIZE_T size = 0;
    ULONG i;
    int result = SCG_EXIT_OK;

    ScgDllType dllType = GetDllType(lpFileName);

    if (dllType == ScgUnknown) {
        fprintf_s(stderr, "scg: unknown or corrupted dll, must be ntdll/win32u/iumdll\n");
        return SCG_EXIT_FATAL;
    }

    if (!MapInputFileFlat(lpFileName, &base, &size)) {
        fprintf_s(stderr, "scg: cannot load input file, GetLastError %lu\n", GetLastError());
        return SCG_EXIT_FATAL;
    }

    RtlSecureZeroMemory(&stats, sizeof(stats));

    __try {

        if (!InitImage(base, size, &image)) {
            fprintf_s(stderr, "scg: unsupported or corrupted PE image\n");
            result = SCG_EXIT_FATAL;
            __leave;
        }

        exportDirectory = (PIMAGE_EXPORT_DIRECTORY)RvaToPtrChecked(&image,
            image.ExportRva,
            sizeof(IMAGE_EXPORT_DIRECTORY));

        if (exportDirectory == NULL ||
            exportDirectory->NumberOfNames == 0 ||
            exportDirectory->NumberOfNames > SCG_MAX_NAMES)
        {
            fprintf_s(stderr, "scg: bad export directory\n");
            result = SCG_EXIT_FATAL;
            __leave;
        }

        nameTable = (PULONG)RvaToPtrChecked(&image,
            exportDirectory->AddressOfNames,
            (SIZE_T)exportDirectory->NumberOfNames * sizeof(ULONG));

        ordinalTable = (PUSHORT)RvaToPtrChecked(&image,
            exportDirectory->AddressOfNameOrdinals,
            (SIZE_T)exportDirectory->NumberOfNames * sizeof(USHORT));

        functionTable = (PULONG)RvaToPtrChecked(&image,
            exportDirectory->AddressOfFunctions,
            (SIZE_T)exportDirectory->NumberOfFunctions * sizeof(ULONG));

        if (nameTable == NULL || ordinalTable == NULL || functionTable == NULL) {
            fprintf_s(stderr, "scg: bad export tables\n");
            result = SCG_EXIT_FATAL;
            __leave;
        }

        stats.Exports = exportDirectory->NumberOfNames;

        for (i = 0; i < exportDirectory->NumberOfNames; i++) {

            LPCSTR name = GetStringAtRva(&image, nameTable[i]);
            USHORT ordinal = ordinalTable[i];

            if (name == NULL || ordinal >= exportDirectory->NumberOfFunctions) {
                stats.Unresolved += 1;
                fprintf_s(stderr, "scg: bad export entry %lu\n", i);
                continue;
            }

            ProcessExportEntry(&image,
                functionTable[ordinal],
                name,
                dllType,
                Verbose,
                &stats);
        }

        fprintf_s(stderr,
            "scg: type %d machine %04lx exports %lu candidates %lu resolved %lu placeholder %lu (stubs %lu) non-syscall %lu unresolved %lu forwarded %lu skipped %lu\n",
            (int)dllType,
            (ULONG)image.Machine,
            stats.Exports,
            stats.Candidates,
            stats.Resolved,
            stats.Placeholders,
            stats.PlaceholderRvaCount,
            stats.KnownNonSyscall,
            stats.Unresolved,
            stats.Forwarded,
            stats.Skipped);

        if (stats.Resolved == 0)
            result = SCG_EXIT_FATAL;
        else if (stats.Unresolved != 0)
            result = SCG_EXIT_PARTIAL;
    }
    __finally {
        UnmapViewOfFile(base);
        if (AbnormalTermination()) {
            fprintf_s(stderr, "scg: unexpected exception occurred\n");
            result = SCG_EXIT_FATAL;
        }
    }

    return result;
}

/*
* main
*
* Purpose:
*
* Program entry point.
*
*/
int main()
{
    ULONG paramLength = 0, optLength = 0;
    WCHAR szInputFile[MAX_PATH + 1];
    WCHAR szOption[16];
    PVOID pvEnable = (PVOID)1;
    BOOLEAN verbose = FALSE;

    HeapSetInformation(GetProcessHeap(), HeapEnableTerminationOnCorruption, &pvEnable, sizeof(pvEnable));

    RtlSecureZeroMemory(szInputFile, sizeof(szInputFile));
    RtlSecureZeroMemory(szOption, sizeof(szOption));

    GetCommandLineParam(GetCommandLine(), 1, szInputFile, MAX_PATH, &paramLength);
    if (paramLength > 0) {

        GetCommandLineParam(GetCommandLine(), 2, szOption, RTL_NUMBER_OF(szOption) - 1, &optLength);
        if (optLength > 0 && _strcmpi(szOption, L"-v") == 0)
            verbose = TRUE;

        return ParseInputFile((LPCWSTR)szInputFile, verbose);
    }

    fprintf_s(stderr,
        "Syscall Generator (NTOS/WIN32K/IUM)\n"
        "Supports ntdll/win32u/iumdll dlls as targets\n"
        "Usage: scg filename [-v]\n"
        "Table goes to stdout, diagnostics to stderr.\n"
        "Exit codes: 0 ok, 1 usage, 2 fatal, 3 partial (some exports unresolved)\n");

    return SCG_EXIT_USAGE;
}
