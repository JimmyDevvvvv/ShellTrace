"""
Export tables for the fake DLLs: every name a sample can find by hash or by
GetProcAddress, with its stdcall argument count.

The argument count matters even for APIs with no Python handler: when an
unmodeled stdcall API returns, the callee pops argc*4 bytes, and getting
that wrong corrupts the stack. Functions listed in CDECL are caller-cleaned.

These lists cover the APIs shellcode and loaders commonly use; they are a
subset of the real DLLs' exports (real kernel32 has ~1,600).
"""

_KERNEL32 = """
AddVectoredExceptionHandler 2
AllocConsole 0
AttachConsole 1
Beep 2
CheckRemoteDebuggerPresent 2
CloseHandle 1
CompareStringA 6
CompareStringW 6
ConnectNamedPipe 2
CopyFileA 3
CopyFileW 3
CopyFileExA 6
CreateDirectoryA 2
CreateDirectoryW 2
CreateEventA 4
CreateEventW 4
CreateFileA 7
CreateFileW 7
CreateFileMappingA 6
CreateFileMappingW 6
CreateHardLinkA 3
CreateMutexA 3
CreateMutexW 3
CreateNamedPipeA 8
CreateNamedPipeW 8
CreatePipe 4
CreateProcessA 10
CreateProcessW 10
CreateProcessInternalW 12
CreateRemoteThread 7
CreateSemaphoreA 4
CreateThread 6
CreateToolhelp32Snapshot 2
CreateWaitableTimerA 3
DebugActiveProcess 1
DebugBreak 0
DecodePointer 1
DeleteCriticalSection 1
DeleteFileA 1
DeleteFileW 1
DeviceIoControl 8
DisableThreadLibraryCalls 1
DisconnectNamedPipe 1
DuplicateHandle 7
EncodePointer 1
EnterCriticalSection 1
ExitProcess 1
ExitThread 1
ExpandEnvironmentStringsA 3
ExpandEnvironmentStringsW 3
FatalAppExitA 2
FindClose 1
FindFirstFileA 2
FindFirstFileW 2
FindNextFileA 2
FindNextFileW 2
FindResourceA 3
FindResourceW 3
FlushFileBuffers 1
FlushInstructionCache 3
FormatMessageA 7
FreeConsole 0
FreeEnvironmentStringsA 1
FreeEnvironmentStringsW 1
FreeLibrary 1
FreeResource 1
GetACP 0
GetCommandLineA 0
GetCommandLineW 0
GetComputerNameA 2
GetComputerNameW 2
GetComputerNameExA 3
GetConsoleMode 2
GetConsoleWindow 0
GetCurrentDirectoryA 2
GetCurrentDirectoryW 2
GetCurrentProcess 0
GetCurrentProcessId 0
GetCurrentThread 0
GetCurrentThreadId 0
GetDiskFreeSpaceExA 4
GetDiskFreeSpaceExW 4
GetDriveTypeA 1
GetEnvironmentStrings 0
GetEnvironmentStringsW 0
GetEnvironmentVariableA 3
GetEnvironmentVariableW 3
GetExitCodeProcess 2
GetExitCodeThread 2
GetFileAttributesA 1
GetFileAttributesW 1
GetFileSize 2
GetFileSizeEx 2
GetFileTime 4
GetFileType 1
GetFullPathNameA 4
GetLastError 0
GetLocalTime 1
GetLogicalDrives 0
GetLongPathNameA 3
GetModuleFileNameA 3
GetModuleFileNameW 3
GetModuleHandleA 1
GetModuleHandleW 1
GetModuleHandleExA 3
GetModuleHandleExW 3
GetNativeSystemInfo 1
GetOEMCP 0
GetPriorityClass 1
GetProcAddress 2
GetProcessHeap 0
GetProcessId 1
GetProcessIdOfThread 1
GetStartupInfoA 1
GetStartupInfoW 1
GetStdHandle 1
GetSystemDefaultLangID 0
GetSystemDirectoryA 2
GetSystemDirectoryW 2
GetSystemInfo 1
GetSystemTime 1
GetSystemTimeAsFileTime 1
GetSystemWindowsDirectoryA 2
GetTempFileNameA 4
GetTempFileNameW 4
GetTempPathA 2
GetTempPathW 2
GetThreadContext 2
GetThreadLocale 0
GetTickCount 0
GetTickCount64 0
GetTimeZoneInformation 1
GetUserDefaultLCID 0
GetUserDefaultLangID 0
GetUserDefaultUILanguage 0
GetVersion 0
GetVersionExA 1
GetVersionExW 1
GetVolumeInformationA 8
GetVolumeInformationW 8
GetWindowsDirectoryA 2
GetWindowsDirectoryW 2
GlobalAlloc 2
GlobalFree 1
GlobalLock 1
GlobalMemoryStatusEx 1
GlobalUnlock 1
HeapAlloc 3
HeapCreate 3
HeapDestroy 1
HeapFree 3
HeapReAlloc 4
HeapSize 3
InitializeCriticalSection 1
InterlockedCompareExchange 3
InterlockedDecrement 1
InterlockedExchange 2
InterlockedIncrement 1
IsBadReadPtr 2
IsDebuggerPresent 0
IsProcessorFeaturePresent 1
IsWow64Process 2
K32EnumProcesses 3
K32GetModuleBaseNameA 4
LeaveCriticalSection 1
LoadLibraryA 1
LoadLibraryExA 3
LoadLibraryExW 3
LoadLibraryW 1
LoadResource 2
LocalAlloc 2
LocalFree 1
LockResource 1
MapViewOfFile 5
Module32First 2
Module32Next 2
MoveFileA 2
MoveFileExA 3
MoveFileW 2
MultiByteToWideChar 6
OpenEventA 3
OpenMutexA 3
OpenMutexW 3
OpenProcess 3
OpenThread 3
OutputDebugStringA 1
OutputDebugStringW 1
PeekNamedPipe 6
Process32First 2
Process32FirstW 2
Process32Next 2
Process32NextW 2
QueryPerformanceCounter 1
QueryPerformanceFrequency 1
QueueUserAPC 3
RaiseException 4
ReadConsoleA 5
ReadFile 5
ReadProcessMemory 5
ReleaseMutex 1
RemoveDirectoryA 1
RemoveVectoredExceptionHandler 1
ResumeThread 1
RtlUnwind 4
SetConsoleCtrlHandler 2
SetCurrentDirectoryA 1
SetEndOfFile 1
SetEnvironmentVariableA 2
SetErrorMode 1
SetEvent 1
SetFileApisToOEM 0
SetFileAttributesA 2
SetFilePointer 4
SetFileTime 4
SetHandleInformation 3
SetLastError 1
SetPriorityClass 2
SetStdHandle 2
SetThreadContext 2
SetUnhandledExceptionFilter 1
SetWaitableTimer 6
SizeofResource 2
Sleep 1
SleepEx 2
SuspendThread 1
SwitchToThread 0
TerminateProcess 2
TerminateThread 2
Thread32First 2
Thread32Next 2
TlsAlloc 0
TlsFree 1
TlsGetValue 1
TlsSetValue 2
UnhandledExceptionFilter 1
UnmapViewOfFile 1
VirtualAlloc 4
VirtualAllocEx 5
VirtualFree 3
VirtualFreeEx 4
VirtualLock 2
VirtualProtect 4
VirtualProtectEx 5
VirtualQuery 3
VirtualQueryEx 4
WaitForMultipleObjects 4
WaitForSingleObject 2
WaitForSingleObjectEx 3
WideCharToMultiByte 8
WinExec 2
Wow64DisableWow64FsRedirection 1
Wow64RevertWow64FsRedirection 1
WriteConsoleA 5
WriteFile 5
WriteProcessMemory 5
lstrcatA 2
lstrcatW 2
lstrcmpA 2
lstrcmpW 2
lstrcmpiA 2
lstrcmpiW 2
lstrcpyA 2
lstrcpyW 2
lstrcpynA 3
lstrlenA 1
lstrlenW 1
RtlAddFunctionTable 3
RtlDeleteFunctionTable 1
RtlCaptureContext 1
RtlLookupFunctionEntry 3
"""

_KERNELBASE = """
CheckRemoteDebuggerPresent 2
CloseHandle 1
CreateFileA 7
CreateFileW 7
CreateMutexA 3
CreateMutexW 3
CreateProcessA 10
CreateProcessW 10
CreateRemoteThreadEx 8
DeleteFileA 1
ExpandEnvironmentStringsA 3
GetComputerNameExA 3
GetEnvironmentVariableA 3
GetLastError 0
GetModuleFileNameA 3
GetModuleFileNameW 3
GetModuleHandleA 1
GetModuleHandleW 1
GetNativeSystemInfo 1
GetProcAddress 2
GetSystemInfo 1
GetTempPathA 2
GetTempPathW 2
GetTickCount 0
GetVersionExA 1
GetVersionExW 1
GlobalMemoryStatusEx 1
IsDebuggerPresent 0
LoadLibraryA 1
LoadLibraryExA 3
LoadLibraryExW 3
LoadLibraryW 1
MultiByteToWideChar 6
OpenProcess 3
OutputDebugStringA 1
ReadFile 5
RegCloseKey 1
RegCreateKeyExA 9
RegCreateKeyExW 9
RegOpenKeyExA 5
RegOpenKeyExW 5
RegQueryValueExA 6
RegSetValueExA 6
RegSetValueExW 6
SetLastError 1
Sleep 1
SleepEx 2
TerminateProcess 2
VirtualAlloc 4
VirtualAllocEx 5
VirtualFree 3
VirtualProtect 4
WideCharToMultiByte 8
WriteFile 5
WriteProcessMemory 5
lstrcmpiA 2
lstrlenA 1
"""

_NTDLL = """
DbgBreakPoint 0
DbgUiRemoteBreakin 1
LdrGetDllHandle 4
LdrGetProcedureAddress 4
LdrLoadDll 4
NtAllocateVirtualMemory 6
NtClose 1
NtContinue 2
NtCreateFile 11
NtCreateSection 7
NtCreateThreadEx 11
NtCreateUserProcess 11
NtDelayExecution 2
NtFreeVirtualMemory 4
NtGetContextThread 2
NtMapViewOfSection 10
NtOpenProcess 4
NtProtectVirtualMemory 5
NtQueryInformationProcess 5
NtQueryInformationThread 5
NtQueryObject 5
NtQuerySystemInformation 4
NtQuerySystemTime 1
NtQueryVirtualMemory 6
NtQueueApcThread 5
NtRaiseException 3
NtReadFile 9
NtReadVirtualMemory 5
NtResumeThread 2
NtSetContextThread 2
NtSetInformationProcess 4
NtSetInformationThread 4
NtSuspendThread 2
NtTerminateProcess 2
NtTestAlert 0
NtUnmapViewOfSection 2
NtWaitForSingleObject 3
NtWriteFile 9
NtWriteVirtualMemory 5
NtYieldExecution 0
RtlAddVectoredExceptionHandler 2
RtlAdjustPrivilege 4
RtlAllocateHeap 3
RtlComputeCrc32 3
RtlCreateHeap 6
RtlCreateUserThread 10
RtlDecodePointer 1
RtlDecompressBuffer 6
RtlEncodePointer 1
RtlExitUserProcess 1
RtlExitUserThread 1
RtlFillMemory 3
RtlFreeHeap 3
RtlGetCurrentPeb 0
RtlGetVersion 1
RtlInitAnsiString 2
RtlInitUnicodeString 2
RtlMoveMemory 3
RtlNtStatusToDosError 1
RtlZeroMemory 2
ZwAllocateVirtualMemory 6
ZwClose 1
ZwCreateThreadEx 11
ZwDelayExecution 2
ZwMapViewOfSection 10
ZwProtectVirtualMemory 5
ZwQueryInformationProcess 5
ZwSetInformationThread 4
ZwUnmapViewOfSection 2
ZwWriteVirtualMemory 5
_stricmp 2
memcpy 3
memset 3
sprintf 2
strlen 1
wcslen 1
RtlAddFunctionTable 3
RtlDeleteFunctionTable 1
__C_specific_handler 4
RtlCaptureContext 1
RtlRestoreContext 2
ZwContinue 2
RtlLookupFunctionEntry 3
RtlVirtualUnwind 8
RtlRaiseException 1
EtwEventWrite 5
EtwEventWriteFull 9
EtwEventRegister 4
EtwNotificationRegister 5
RtlCopyMemory 3
"""

_USER32 = """
BlockInput 1
CallNextHookEx 4
CharLowerA 1
CharUpperA 1
CloseClipboard 0
CreateWindowExA 12
DefWindowProcA 4
DispatchMessageA 1
EmptyClipboard 0
EnumWindows 2
ExitWindowsEx 2
FindWindowA 2
FindWindowExA 4
FindWindowW 2
GetAsyncKeyState 1
GetClipboardData 1
GetCursorPos 1
GetDC 1
GetDesktopWindow 0
GetForegroundWindow 0
GetKeyState 1
GetKeyboardLayout 1
GetKeyboardLayoutList 2
GetLastInputInfo 1
GetMessageA 4
GetSystemMetrics 1
GetWindowTextA 3
GetWindowThreadProcessId 2
IsWindowVisible 1
LoadCursorA 2
LoadIconA 2
MessageBeep 1
MessageBoxA 4
MessageBoxExA 5
MessageBoxW 4
OpenClipboard 1
PeekMessageA 5
PostMessageA 4
RegisterClassExA 1
ReleaseDC 2
SendMessageA 4
SetClipboardData 2
SetWindowsHookExA 4
SetWindowsHookExW 4
ShowWindow 2
SystemParametersInfoA 4
TranslateMessage 1
UnhookWindowsHookEx 1
keybd_event 4
mouse_event 5
wsprintfA 2
wsprintfW 2
"""

_WS2_32 = """
WSACleanup 0
WSAConnect 7
WSAEventSelect 3
WSAGetLastError 0
WSAIoctl 9
WSARecv 7
WSASend 7
WSASetLastError 1
WSASocketA 6
WSASocketW 6
WSAStartup 2
accept 3
bind 3
closesocket 1
connect 3
freeaddrinfo 1
getaddrinfo 4
gethostbyname 1
gethostname 2
getpeername 3
getsockname 3
getsockopt 5
htonl 1
htons 1
inet_addr 1
inet_ntoa 1
ioctlsocket 3
listen 2
ntohl 1
ntohs 1
recv 4
recvfrom 6
select 5
send 4
sendto 6
setsockopt 5
shutdown 2
socket 3
"""

_ADVAPI32 = """
AdjustTokenPrivileges 6
ChangeServiceConfigA 11
CloseServiceHandle 1
ControlService 3
CreateProcessAsUserA 11
CreateProcessWithLogonW 11
CreateServiceA 13
CreateServiceW 13
CryptAcquireContextA 5
CryptAcquireContextW 5
CryptCreateHash 5
CryptDecrypt 6
CryptDeriveKey 5
CryptDestroyHash 1
CryptDestroyKey 1
CryptEncrypt 7
CryptGenRandom 3
CryptHashData 4
CryptReleaseContext 2
DeleteService 1
GetTokenInformation 5
GetUserNameA 2
GetUserNameW 2
ImpersonateLoggedOnUser 1
LookupPrivilegeValueA 3
LookupPrivilegeValueW 3
OpenProcessToken 3
OpenSCManagerA 3
OpenSCManagerW 3
OpenServiceA 3
OpenThreadToken 4
RegCloseKey 1
RegCreateKeyA 3
RegCreateKeyExA 9
RegCreateKeyExW 9
RegDeleteKeyA 2
RegDeleteValueA 2
RegEnumKeyExA 8
RegEnumValueA 8
RegOpenKeyA 3
RegOpenKeyExA 5
RegOpenKeyExW 5
RegQueryValueExA 6
RegQueryValueExW 6
RegSetValueExA 6
RegSetValueExW 6
RevertToSelf 0
StartServiceA 3
SystemFunction032 2
SystemFunction036 2
"""

_WININET = """
FtpGetFileA 7
FtpOpenFileA 5
FtpPutFileA 5
HttpAddRequestHeadersA 4
HttpOpenRequestA 8
HttpOpenRequestW 8
HttpQueryInfoA 5
HttpSendRequestA 5
HttpSendRequestW 5
InternetCheckConnectionA 3
InternetCloseHandle 1
InternetConnectA 8
InternetConnectW 8
InternetCrackUrlA 4
InternetErrorDlg 5
InternetGetConnectedState 2
InternetOpenA 5
InternetOpenUrlA 6
InternetOpenUrlW 6
InternetOpenW 5
InternetQueryOptionA 4
InternetReadFile 4
InternetSetOptionA 4
InternetWriteFile 4
"""

_URLMON = """
ObtainUserAgentString 3
URLDownloadToCacheFileA 6
URLDownloadToFileA 5
URLDownloadToFileW 5
URLOpenBlockingStreamA 5
"""

_SHELL32 = """
CommandLineToArgvW 2
ExtractIconA 3
IsUserAnAdmin 0
SHCreateDirectoryExA 3
SHFileOperationA 1
SHGetFolderPathA 5
SHGetFolderPathW 5
SHGetKnownFolderPath 4
SHGetSpecialFolderPathA 4
ShellExecuteA 6
ShellExecuteExA 1
ShellExecuteExW 1
ShellExecuteW 6
Shell_NotifyIconA 2
"""

_MSVCRT = """
_beginthreadex 6
_exit 1
_snprintf 3
_stricmp 2
_wsystem 1
atoi 1
calloc 2
exit 1
fclose 1
fopen 2
fputs 2
fread 4
free 1
fwrite 4
getenv 1
malloc 1
memcmp 3
memcpy 3
memmove 3
memset 3
printf 1
rand 0
realloc 2
sprintf 2
srand 1
strcat 2
strchr 2
strcmp 2
strcpy 2
strlen 1
strncmp 3
strncpy 3
strstr 2
system 1
time 1
wcscpy 2
wcslen 1
"""

CDECL = {
    "msvcrt.dll": {n.split()[0] for n in _MSVCRT.split("\n") if n.strip()},
    "ntdll.dll": {"memcpy", "memset", "sprintf", "strlen", "wcslen", "_stricmp"},
    "user32.dll": {"wsprintfA", "wsprintfW"},
}


def _parse(block):
    out = {}
    for line in block.strip().splitlines():
        name, argc = line.split()
        out[name] = int(argc)
    return out


_AMSI = """
AmsiInitialize 2
AmsiOpenSession 2
AmsiScanBuffer 6
AmsiScanString 5
AmsiCloseSession 2
AmsiUninitialize 1
"""

DLLS = {
    "amsi.dll": _parse(_AMSI),
    "kernel32.dll": _parse(_KERNEL32),
    "kernelbase.dll": _parse(_KERNELBASE),
    "ntdll.dll": _parse(_NTDLL),
    "user32.dll": _parse(_USER32),
    "ws2_32.dll": _parse(_WS2_32),
    "advapi32.dll": _parse(_ADVAPI32),
    "wininet.dll": _parse(_WININET),
    "urlmon.dll": _parse(_URLMON),
    "shell32.dll": _parse(_SHELL32),
    "msvcrt.dll": _parse(_MSVCRT),
}

ALIASES = {"wsock32.dll": "ws2_32.dll"}


def normalize_dll_name(name):
    n = name.strip().lower().replace("/", "\\").split("\\")[-1]
    if "." not in n:
        n += ".dll"
    return ALIASES.get(n, n)


def register_exports(dll, exports, cdecl=()):
    """Add (or extend) a fake DLL's export list: {name: stdcall_argc}.
    Used by plugins to make more APIs resolvable."""
    n = normalize_dll_name(dll)
    DLLS.setdefault(n, {}).update(exports)
    if cdecl:
        CDECL.setdefault(n, set()).update(cdecl)
