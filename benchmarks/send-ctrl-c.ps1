# Press Ctrl+C in the console of another process. Runs in a process of its
# own, because it has to leave its own console to enter that one.
param([Parameter(Mandatory)] [int] $ProcessId)
$ErrorActionPreference = 'Stop'
Add-Type -Namespace Native -Name Console -MemberDefinition @'
[DllImport("kernel32.dll", SetLastError = true)] public static extern bool FreeConsole();
[DllImport("kernel32.dll", SetLastError = true)] public static extern bool AttachConsole(uint pid);
[DllImport("kernel32.dll", SetLastError = true)] public static extern bool SetConsoleCtrlHandler(IntPtr handler, bool add);
[DllImport("kernel32.dll", SetLastError = true)] public static extern bool GenerateConsoleCtrlEvent(uint type, uint group);
'@
$null = [Native.Console]::FreeConsole()
if (-not [Native.Console]::AttachConsole($ProcessId)) { exit 1 }
$null = [Native.Console]::SetConsoleCtrlHandler([IntPtr]::Zero, $true) # not for us
if (-not [Native.Console]::GenerateConsoleCtrlEvent(0, 0)) { exit 1 }
exit 0
