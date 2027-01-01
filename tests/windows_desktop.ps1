# Run with Windows PowerShell on an interactive Windows desktop.
param(
    [Parameter(Mandatory, ParameterSetName="Packages")][string]$PackageDir,
    [Parameter(Mandatory, ParameterSetName="Binary")][string]$DesktopBinary
)
$ErrorActionPreference = 'Stop'

Add-Type -AssemblyName UIAutomationClient, UIAutomationTypes, WindowsBase
Add-Type -ReferencedAssemblies @(
    [System.Windows.Automation.AutomationElement].Assembly.Location
    [System.Windows.Automation.AutomationElementIdentifiers].Assembly.Location
    [System.Windows.Point].Assembly.Location
) -TypeDefinition @'
using System;
using System.Diagnostics;
using System.IO;
using System.Runtime.InteropServices;
using System.Threading.Tasks;
using System.Windows.Automation;

public static class DesktopSmoke {
    const ushort Ctrl = 0x11, Alt = 0x12, F4 = 0x73;

    [DllImport("user32.dll")] static extern IntPtr GetForegroundWindow();
    [DllImport("user32.dll")] static extern bool SetForegroundWindow(IntPtr window);
    [DllImport("user32.dll")] static extern bool IsIconic(IntPtr window);
    [DllImport("user32.dll")] static extern bool IsWindowVisible(IntPtr window);
    [DllImport("user32.dll")] static extern bool ShowWindowAsync(IntPtr window, int command);
    [DllImport("user32.dll", SetLastError=true)]
    static extern uint SendInput(uint count, Input[] inputs, int size);

    // x64 INPUT union with its KEYBDINPUT member.
    [StructLayout(LayoutKind.Explicit, Size=40)]
    struct Input {
        [FieldOffset(0)] public uint type;
        [FieldOffset(8)] public ushort key;
        [FieldOffset(12)] public uint flags;
        public Input(ushort key, bool up) {
            type = 1;
            this.key = key;
            flags = up ? 2u : 0u;
        }
    }

    static void Chord(IntPtr window, ushort mod, ushort key) {
        if (window == IntPtr.Zero || GetForegroundWindow() != window)
            throw new Exception("Nexus is not in the foreground");
        var keys = new[] {new Input(mod, false), new Input(key, false),
                          new Input(key, true), new Input(mod, true)};
        if (SendInput((uint)keys.Length, keys, Marshal.SizeOf(typeof(Input))) != keys.Length)
            throw new System.ComponentModel.Win32Exception(Marshal.GetLastWin32Error());
    }

    static async Task Expect(string action, Func<bool> ready) {
        var clock = Stopwatch.StartNew();
        while (!ready()) {
            if (clock.Elapsed.TotalSeconds > 12) throw new TimeoutException(action);
            await Task.Delay(50).ConfigureAwait(false);
        }
        Console.WriteLine("PASS {0} ({1} ms)", action, clock.ElapsedMilliseconds);
    }

    // Windows can retain a mapped executable briefly after the process exits.
    public static async Task Clean(string directory) {
        for (int retry = 0; ; retry++) {
            try {
                Directory.Delete(directory, true);
                return;
            } catch (Exception error) {
                if (retry >= 6 || !(error is IOException || error is UnauthorizedAccessException)) throw;
            }
            await Task.Delay(50 << retry).ConfigureAwait(false);
        }
    }

    static bool HasControl(IntPtr hwnd, string name, string zh) {
        try {
            return AutomationElement.FromHandle(hwnd).FindFirst(TreeScope.Descendants, new OrCondition(
                new PropertyCondition(AutomationElement.NameProperty, name),
                new PropertyCondition(AutomationElement.NameProperty, zh))) != null;
        } catch (ElementNotAvailableException) {
            // Slint can replace the accessibility tree while changing pages.
            return false;
        }
    }

    static async Task CheckTabs(IntPtr hwnd) {
        SetForegroundWindow(hwnd);
        await Expect("foreground", () => GetForegroundWindow() == hwnd);
        Func<bool> home = () => HasControl(hwnd, "Routing mode", "\u8def\u7531\u6a21\u5f0f");
        await Expect("Home", home);
        Chord(hwnd, Ctrl, '2');
        await Expect("Ctrl+2 opens Outbounds", () => HasControl(hwnd, "New Outbound", "\u65b0\u5efa\u51fa\u7ad9"));
        Chord(hwnd, Ctrl, '1');
        await Expect("Ctrl+1 returns Home", home);
    }

    static async Task Relaunch(Process app, string state) {
        using (var second = Process.Start(app.StartInfo)) {
            try {
                await Expect("second launch exits", () => second.HasExited);
                if (second.ExitCode != 0) throw new Exception("Second launch failed");
            } finally {
                if (!second.HasExited) second.Kill();
            }
        }
        await Expect(state + " restored in original PID " + app.Id, () => {
            app.Refresh();
            if (app.HasExited) throw new Exception("Original process exited during restore");
            return IsWindowVisible(app.MainWindowHandle) &&
                   app.MainWindowTitle == "Nexus" && !IsIconic(app.MainWindowHandle);
        });
        await CheckTabs(app.MainWindowHandle);
    }

    public static async Task Run(string exe, string data) {
        var start = new ProcessStartInfo(exe) {
            WorkingDirectory = Path.GetDirectoryName(exe), UseShellExecute = false
        };
        start.EnvironmentVariables["NEXUS_DATA_DIR"] = data;
        start.EnvironmentVariables.Remove("NEXUS_DISABLE_NATIVE_TRAY");
        using (var app = Process.Start(start)) {
            try {
                await Expect("Nexus window", () => {
                    app.Refresh();
                    if (app.HasExited) throw new Exception("Exited on startup: " + app.ExitCode);
                    return app.MainWindowHandle != IntPtr.Zero && app.MainWindowTitle == "Nexus";
                });
                var window = app.MainWindowHandle;
                await CheckTabs(window);
                ShowWindowAsync(window, 6); // SW_MINIMIZE
                await Expect("minimized", () => IsIconic(window));
                await Relaunch(app, "minimized window");
                window = app.MainWindowHandle;
                Chord(window, Alt, F4);
                await Expect("hidden in tray", () => {
                    if (app.HasExited) throw new Exception("Alt+F4 exited instead of hiding");
                    return !IsWindowVisible(window);
                });
                await Relaunch(app, "tray window");
                Chord(app.MainWindowHandle, Ctrl, 'Q');
                await Expect("Ctrl+Q exits", () => app.HasExited);
                if (app.ExitCode != 0) throw new Exception("Exit code " + app.ExitCode);
            } finally {
                if (!app.HasExited) app.Kill();
            }
        }
    }
}
'@

function Test-WindowsCore([string]$Archive, [string]$Destination) {
    Write-Host "Testing $Archive SHA256 $((Get-FileHash -LiteralPath $Archive).Hash)"
    Expand-Archive -LiteralPath $Archive -DestinationPath $Destination
    $coreName = 'nxd.exe'
    $core = Join-Path $Destination $coreName
    $info = & $core version --json | ConvertFrom-Json
    if ($LASTEXITCODE -ne 0 -or !$info.version -or $info.os -ne 'windows' -or $info.arch -ne 'x86_64' -or
        $info.backend -ne 'iocp') {
        throw "Unexpected Windows core in $Archive"
    }
    Write-Host "PASS $coreName $($info.version) $($info.arch) $($info.backend)"
    foreach ($example in 'socks5.kdl','mixed.kdl') {
        & $core check -c "$PSScriptRoot\..\docs\configuration\examples\$example"
        if ($LASTEXITCODE -ne 0) { throw "Failed to check $example" }
        Write-Host "PASS $example"
    }
}

$temp = Join-Path ([IO.Path]::GetTempPath()) ("nexus-ui-" + [guid]::NewGuid())
New-Item -ItemType Directory -Path $temp | Out-Null
try {
    if ($PackageDir) {
        $archives = @(Get-ChildItem -LiteralPath $PackageDir -Filter 'nexus-desktop-*-windows-amd64.zip' -File)
        if ($archives.Count -ne 1) { throw 'Expected one Windows desktop package' }
        $standalone = $archives[0].Name -replace '^nexus-desktop-', 'nexus-'
        Test-WindowsCore (Join-Path $PackageDir $standalone) "$temp\standalone"
        Test-WindowsCore $archives[0].FullName "$temp\app"
        & python "$PSScriptRoot\windows_protocol_modules.py" "$temp\standalone\nxd.exe" --desktop "$temp\app\nxd.exe"
        if ($LASTEXITCODE -ne 0) { throw 'Windows protocol package verification failed' }
        if (!(Test-Path -LiteralPath "$temp\app\slint_cpp.dll" -PathType Leaf)) { throw 'Missing slint_cpp.dll' }
        $DesktopBinary = "$temp\app\nxui.exe"
    }
    [void][DesktopSmoke]::Run((Resolve-Path -LiteralPath $DesktopBinary).Path, "$temp\data").GetAwaiter().GetResult()
} finally {
    [void][DesktopSmoke]::Clean($temp).GetAwaiter().GetResult()
}
