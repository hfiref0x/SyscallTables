rem example command script
rem assuming scg64 and sstc both located in data directory

set arg1=%1
C:\SyscallTables\data\scg64 Z:\WindowsNT\%arg1%\ntdll.dll >C:\SyscallTables\data\X86_64\NT10\ntos\%arg1%.txt
C:\SyscallTables\data\scg64 Z:\WindowsNT\%arg1%\win32u.dll >C:\SyscallTables\data\X86_64\NT10\win32k\%arg1%.txt

C:\SyscallTables\scg64 Z:\arm64\%arg1%\ntdll.dll >C:\SyscallTables\data\ARM64\NT10\ntos\%arg1%.txt
C:\SyscallTables\scg64 Z:\arm64\%arg1%\win32u.dll >C:\SyscallTables\data\ARM64\NT10\win32k\%arg1%.txt

rem generate result tables for x64 windows 10

pushd C:\SyscallTables\data\X86_64\
C:\SyscallTables\data\sstc.exe -h -d NT10
C:\SyscallTables\data\sstc.exe -h -w -d NT10
popd

rem generate result tables for arm64 windows 10

pushd C:\SyscallTables\data\ARM64\
C:\SyscallTables\data\sstc.exe -h -v -d NT10
C:\SyscallTables\data\sstc.exe -h -v -w -d NT10
popd

pause