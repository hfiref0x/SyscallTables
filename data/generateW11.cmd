rem example command script
rem assuming scg64 and sstc both located in data directory

set arg1=%1
C:\SyscallTables\data\scg64 Z:\x64\%arg1%\ntdll.dll >C:\SyscallTables\data\X86_64\W11\ntos\%arg1%.txt
C:\SyscallTables\data\scg64 Z:\x64\%arg1%\win32u.dll >C:\SyscallTables\data\X86_64\W11\win32k\%arg1%.txt

C:\SyscallTables\data\scg64 Z:\arm64\%arg1%\ntdll.dll >C:\SyscallTables\data\ARM64\W11\ntos\%arg1%.txt
C:\SyscallTables\data\scg64 Z:\arm64\%arg1%\win32u.dll >C:\SyscallTables\data\ARM64\W11\win32k\%arg1%.txt

rem generate result tables for x64 windows 11

pushd C:\SyscallTables\data\X86_64\
C:\SyscallTables\data\sstc.exe -h -d W11
C:\SyscallTables\data\sstc.exe -h -w -d W11
popd

rem generate result tables for arm64 windows 11

pushd C:\SyscallTables\data\ARM64\
C:\SyscallTables\data\sstc.exe -h -v -d W11
C:\SyscallTables\data\sstc.exe -h -v -w -d W11
popd
pause