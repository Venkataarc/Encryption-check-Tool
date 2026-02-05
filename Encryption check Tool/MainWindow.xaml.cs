using System;
using System.Diagnostics;
using System.Text;
using System.Text.Json;
using System.Threading.Tasks;
using System.Windows;
using Microsoft.Win32;
using Encryption_check_Tool.Services;

namespace Encryption_check_Tool
{
    /// <summary>
    /// Interaction logic for MainWindow.xaml
    /// </summary>
    public partial class MainWindow : Window
    {
        private bool _hasRunOnce = false;
        private bool _readOnlyMode = false;
        private bool _isEnterpriseManaged = false;
        private readonly PowerShellService _psService = new PowerShellService();
        private bool _testMode = false;
        private readonly StateService _stateService = new StateService();

        public MainWindow()
        {
            InitializeComponent();

            Loaded += MainWindow_Loaded;

            CheckStatusButton.Click += async (_, __) => await CheckStatusAsync();
            ApplyFixButton.Click += ApplyFixButton_Click;
            ResumeProtectionButton.Click += ResumeProtectionButton_Click;
            TestModeCheckBox.Checked += (_, __) => _testMode = true;
            TestModeCheckBox.Unchecked += (_, __) => _testMode = false;
        }

        private bool IsBitLockerSupported()
        {
            try
            {
                // Query edition using PowerShell Get-WmiObject (Win32_OperatingSystem) or registry
                // Use registry fallback for performance: CurrentEdition or EditionID
                using var key = Registry.LocalMachine.OpenSubKey("SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion", writable: false);
                if (key != null)
                {
                    var edition = key.GetValue("EditionID") as string ?? string.Empty;
                    // Normalize
                    edition = edition.Trim();
                    // Editions that typically support BitLocker: Professional, Enterprise, Education
                    if (edition.IndexOf("Professional", StringComparison.OrdinalIgnoreCase) >= 0
                        || edition.IndexOf("Enterprise", StringComparison.OrdinalIgnoreCase) >= 0
                        || edition.IndexOf("Education", StringComparison.OrdinalIgnoreCase) >= 0)
                        return true;

                    return false; // e.g., Home or other unsupported SKUs
                }

                return true; // if we cannot determine, assume supported
            }
            catch
            {
                return true;
            }
        }

        private async void MainWindow_Loaded(object? sender, RoutedEventArgs e)
        {
            // Windows edition check: block remediation on editions that do not support BitLocker (e.g., Home)
            try
            {
                if (!IsBitLockerSupported())
                {
                    var msg = "This Windows edition does not support BitLocker.";
                    AppendLog(msg);
                    MessageBox.Show(msg, "Information", MessageBoxButton.OK, MessageBoxImage.Information);
                    _readOnlyMode = true;
                    ApplyFixButton.IsEnabled = false;
                    ResumeProtectionButton.IsEnabled = false;
                    // Continue to allow status viewing only
                }
            }
            catch (Exception ex)
            {
                AppendLog($"Failed to evaluate Windows edition: {ex.Message}");
            }

            // Detect enterprise management early and block remediation if not managed
            try
            {
                _isEnterpriseManaged = IsEnterpriseManaged();
                if (!_isEnterpriseManaged)
                {
                    var msg = "This device is not enterprise managed. Remediation is disabled.";
                    AppendLog(msg);
                    MessageBox.Show(msg, "Warning", MessageBoxButton.OK, MessageBoxImage.Warning);
                    _readOnlyMode = true;
                    ApplyFixButton.IsEnabled = false;
                    ResumeProtectionButton.IsEnabled = false;
                }
            }
            catch (Exception ex)
            {
                AppendLog($"Failed to detect enterprise management: {ex.Message}");
            }

            // StateService: enforce phase-based execution
            try
            {
                if (_stateService.HasAppliedFix())
                {
                    AppendLog("Apply Fix has already been executed on this device. Apply Fix will remain disabled.");
                    ApplyFixButton.IsEnabled = false;

                    // If resume not yet allowed, allow it now for the next launch after reboot
                    // If the device has rebooted since the fix was applied, mark resume allowed
                    if (_stateService.HasRebootedSinceFix())
                    {
                        if (_stateService.AllowResume())
                        {
                            AppendLog("Device reboot detected since fix; resume protection is now allowed.");
                        }
                    }
                }
            }
            catch (Exception ex)
            {
                AppendLog($"Failed to read state: {ex.Message}");
            }

            await CheckStatusAsync();
        }

        private bool IsEnterpriseManaged()
        {
            try
            {
                // First try dsregcmd to detect Azure AD join state
                try
                {
                    var psi = new ProcessStartInfo
                    {
                        FileName = "dsregcmd.exe",
                        Arguments = "/status",
                        RedirectStandardOutput = true,
                        UseShellExecute = false,
                        CreateNoWindow = true
                    };

                    using var proc = Process.Start(psi);
                    if (proc != null)
                    {
                        var output = proc.StandardOutput.ReadToEnd();
                        proc.WaitForExit(2000);
                        if (!string.IsNullOrEmpty(output) && output.IndexOf("AzureAdJoined : YES", StringComparison.OrdinalIgnoreCase) >= 0)
                            return true;
                    }
                }
                catch
                {
                    // ignore and fallback to registry
                }

                // Fallback: check for enrollments registry key which indicates MDM/Azure enrollments
                using var key = Registry.LocalMachine.OpenSubKey("SOFTWARE\\Microsoft\\Enrollments", writable: false);
                if (key != null)
                {
                    foreach (var name in key.GetSubKeyNames())
                    {
                        // If there are any subkeys, assume device has enrollment info
                        return true;
                    }
                }

                // Additional domain join check
                try
                {
                    using var winKey = Registry.LocalMachine.OpenSubKey("SYSTEM\\CurrentControlSet\\Services\\Tcpip\\Parameters", writable: false);
                    if (winKey != null)
                    {
                        var domain = winKey.GetValue("Domain") as string;
                        if (!string.IsNullOrWhiteSpace(domain))
                            return true;
                    }
                }
                catch { }

                return false;
            }
            catch
            {
                // If detection fails, be conservative and return false (disable remediation)
                return false;
            }
        }

        private async Task CheckStatusAsync()
        {
            AppendLog("Checking BitLocker and TPM status...");

            try
            {
                var bitlockerCommand = "Get-BitLockerVolume -MountPoint 'C:' | Select-Object EncryptionPercentage,ProtectionStatus,VolumeStatus | ConvertTo-Json -Compress";
                var tpmCommand = "Get-Tpm | Select-Object -Property TpmPresent,TpmReady | ConvertTo-Json -Compress";

                var bitlockerOutput = await RunPowerShellAsync(bitlockerCommand);
                var tpmOutput = await RunPowerShellAsync(tpmCommand);

                // Parse BitLocker JSON
                if (!string.IsNullOrWhiteSpace(bitlockerOutput))
                {
                    try
                    {
                        using var doc = JsonDocument.Parse(bitlockerOutput);
                        var root = doc.RootElement;

                        if (root.ValueKind == JsonValueKind.Array && root.GetArrayLength() > 0)
                            root = root[0];

                        if (root.TryGetProperty("EncryptionPercentage", out var encProp))
                            EncryptionPercentageTextBox.Text = encProp.GetRawText().Trim('"');
                        else
                            EncryptionPercentageTextBox.Text = string.Empty;

                        if (root.TryGetProperty("ProtectionStatus", out var protProp))
                            ProtectionStatusTextBox.Text = protProp.GetRawText().Trim('"');
                        else
                            ProtectionStatusTextBox.Text = string.Empty;

                        if (root.TryGetProperty("VolumeStatus", out var volProp))
                            VolumeStatusTextBox.Text = volProp.GetRawText().Trim('"');
                        else
                            VolumeStatusTextBox.Text = string.Empty;
                    }
                    catch (JsonException je)
                    {
                        AppendLog($"Failed to parse BitLocker output: {je.Message}");
                    }
                }
                else
                {
                    AppendLog("No BitLocker information returned.");
                }

                // Parse TPM JSON
                if (!string.IsNullOrWhiteSpace(tpmOutput))
                {
                    try
                    {
                        using var doc = JsonDocument.Parse(tpmOutput);
                        var root = doc.RootElement;

                        if (root.ValueKind == JsonValueKind.Array && root.GetArrayLength() > 0)
                            root = root[0];

                        if (root.TryGetProperty("TpmPresent", out var presentProp))
                            TpmPresentTextBox.Text = presentProp.GetRawText().Trim('"');
                        else
                            TpmPresentTextBox.Text = string.Empty;

                        if (root.TryGetProperty("TpmReady", out var readyProp))
                            TpmReadyTextBox.Text = readyProp.GetRawText().Trim('"');
                        else
                            TpmReadyTextBox.Text = string.Empty;
                    }
                    catch (JsonException je)
                    {
                        AppendLog($"Failed to parse TPM output: {je.Message}");
                    }
                }
                else
                {
                    AppendLog("No TPM information returned.");
                }

                // Hard block: if TPM is not present or not ready, prevent remediation
                var tpmPresentText = TpmPresentTextBox.Text?.Trim() ?? string.Empty;
                var tpmReadyText = TpmReadyTextBox.Text?.Trim() ?? string.Empty;
                var tpmPresent = string.Equals(tpmPresentText, "True", StringComparison.OrdinalIgnoreCase)
                                 || string.Equals(tpmPresentText, "Yes", StringComparison.OrdinalIgnoreCase)
                                 || string.Equals(tpmPresentText, "1", StringComparison.OrdinalIgnoreCase);
                var tpmReady = string.Equals(tpmReadyText, "True", StringComparison.OrdinalIgnoreCase)
                               || string.Equals(tpmReadyText, "Yes", StringComparison.OrdinalIgnoreCase)
                               || string.Equals(tpmReadyText, "1", StringComparison.OrdinalIgnoreCase);

                if (!tpmPresent || !tpmReady)
                {
                    var tpmMsg = "TPM is not ready. BitLocker remediation cannot proceed.";
                    AppendLog(tpmMsg);
                    MessageBox.Show(tpmMsg, "Error", MessageBoxButton.OK, MessageBoxImage.Error);
                    ApplyFixButton.IsEnabled = false;
                    ResumeProtectionButton.IsEnabled = false;
                    _readOnlyMode = true;
                }

                // Guardrail: if BitLocker is not enabled (fully decrypted), disable remediation
                var volumeStatus = VolumeStatusTextBox.Text?.Trim() ?? string.Empty;
                if (string.Equals(volumeStatus, "FullyDecrypted", StringComparison.OrdinalIgnoreCase))
                {
                    var msg = "BitLocker is not enabled on this device. No remediation is required.";
                    AppendLog(msg);
                    MessageBox.Show(msg, "Information", MessageBoxButton.OK, MessageBoxImage.Information);

                    // Disable remediation actions and set read-only mode
                    ApplyFixButton.IsEnabled = false;
                    ResumeProtectionButton.IsEnabled = false;
                    _readOnlyMode = true;
                }

                // Update buttons based on protection status (only if not forced read-only)
                var protectionStatus = ProtectionStatusTextBox.Text?.Trim() ?? string.Empty;

                // Guardrail: if protection is already enabled, block remediation
                if (string.Equals(protectionStatus, "On", StringComparison.OrdinalIgnoreCase))
                {
                    var msg2 = "BitLocker protection is already enabled. No action required.";
                    AppendLog(msg2);
                    MessageBox.Show(msg2, "Information", MessageBoxButton.OK, MessageBoxImage.Information);

                    ApplyFixButton.IsEnabled = false;
                    ResumeProtectionButton.IsEnabled = false;
                    _readOnlyMode = true;
                }

                if (!_readOnlyMode)
                {
                    if (string.Equals(protectionStatus, "Off", StringComparison.OrdinalIgnoreCase))
                    {
                        // Apply Fix should only be enabled if it hasn't already been applied
                        ApplyFixButton.IsEnabled = !_stateService.HasAppliedFix();

                        // Resume Protection allowed only if state indicates resume is permitted and app has run once
                        var resumeAllowed = _stateService.IsResumeAllowed();
                        ResumeProtectionButton.IsEnabled = resumeAllowed && _hasRunOnce;
                        if (resumeAllowed)
                            AppendLog("Resume Protection is available.");
                    }
                    else
                    {
                        ApplyFixButton.IsEnabled = false;
                        ResumeProtectionButton.IsEnabled = false;
                    }
                }

                _hasRunOnce = true;

                AppendLog("Status check completed.");
            }
            catch (Exception ex)
            {
                AppendLog($"Error while checking status: {ex.Message}");
            }
        }

        private async void ApplyFixButton_Click(object? sender, RoutedEventArgs e)
        {
            // Confirm with user before performing system-changing remediation
            var warn = "WARNING:\nThis action will modify system policies to enable encryption ON and reboot the device. hence save all your data and close remaining applications.\nUse only on enterprise-managed systems.\n\nDo you want to continue?";
            var response = MessageBox.Show(warn, "Confirm Remediation", MessageBoxButton.YesNo, MessageBoxImage.Warning);
            if (response != MessageBoxResult.Yes)
            {
                AppendLog("Apply Fix canceled by user.");
                return; // abort with no changes
            }

            ApplyFixButton.IsEnabled = false;
            ResumeProtectionButton.IsEnabled = false;
            CheckStatusButton.IsEnabled = false;

            AppendLog("Starting remediation steps...");

            var scriptBuilder = new StringBuilder();
            scriptBuilder.AppendLine("Write-Output 'STEP:1 Exporting FVE registry to %PUBLIC%'");
            scriptBuilder.AppendLine("& reg export 'HKLM\\SOFTWARE\\Policies\\Microsoft\\FVE' \"$env:PUBLIC\\FVE_backup.reg\" /y");
            scriptBuilder.AppendLine("Start-Sleep -Seconds 2");
            scriptBuilder.AppendLine("Write-Output 'STEP:2 Exporting FVE2 registry to %PUBLIC%'");
            scriptBuilder.AppendLine("& reg export 'HKLM\\SYSTEM\\CurrentControlSet\\Policies\\Microsoft\\FVE' \"$env:PUBLIC\\FVE2_backup.reg\" /y");
            scriptBuilder.AppendLine("Start-Sleep -Seconds 2");

            if (_testMode)
            {
                // In test mode, do not remove; just log intended actions
                scriptBuilder.AppendLine("Write-Output 'TESTMODE: Would remove registry keys: HKLM:\\SOFTWARE\\Policies\\Microsoft\\FVE and HKLM:\\SYSTEM\\CurrentControlSet\\Policies\\Microsoft\\FVE'");
            }
            else
            {
                scriptBuilder.AppendLine("Write-Output 'STEP:3 Removing registry keys'");
                scriptBuilder.AppendLine("Remove-Item -Path 'HKLM:\\SOFTWARE\\Policies\\Microsoft\\FVE' -Recurse -Force -ErrorAction SilentlyContinue");
                scriptBuilder.AppendLine("Remove-Item -Path 'HKLM:\\SYSTEM\\CurrentControlSet\\Policies\\Microsoft\\FVE' -Recurse -Force -ErrorAction SilentlyContinue");
            }

            scriptBuilder.AppendLine("Start-Sleep -Seconds 2");

            if (_testMode)
            {
                scriptBuilder.AppendLine("Write-Output 'TESTMODE: Would remove folders: C:\\Windows\\System32\\GroupPolicy and C:\\Windows\\System32\\GroupPolicyUsers'");
            }
            else
            {
                scriptBuilder.AppendLine("Write-Output 'STEP:4 Removing folders'");
                scriptBuilder.AppendLine("Remove-Item -Path 'C:\\Windows\\System32\\GroupPolicy' -Recurse -Force -ErrorAction SilentlyContinue");
                scriptBuilder.AppendLine("Remove-Item -Path 'C:\\Windows\\System32\\GroupPolicyUsers' -Recurse -Force -ErrorAction SilentlyContinue");
            }

            scriptBuilder.AppendLine("Write-Output 'DONE'");
            var script = scriptBuilder.ToString();

            try
            {
                if (_testMode)
                {
                    AppendLog("TEST MODE ENABLED: Simulation only — no destructive changes will be made.");
                    AppendLog("TEST MODE: SKIP remove registry keys: HKLM\\SOFTWARE\\Policies\\Microsoft\\FVE and HKLM\\SYSTEM\\CurrentControlSet\\Policies\\Microsoft\\FVE");
                    AppendLog("TEST MODE: SKIP remove folders: C:\\Windows\\System32\\GroupPolicy and C:\\Windows\\System32\\GroupPolicyUsers");
                    AppendLog("TEST MODE: SKIP reboot");
                }

                var resultJson = await _psService.RunAsync(script);
                // Try to parse and log the Output property
                try
                {
                    using var doc = JsonDocument.Parse(resultJson ?? string.Empty);
                    var root = doc.RootElement;
                    if (root.TryGetProperty("Output", out var outProp))
                    {
                        var output = outProp.GetString() ?? string.Empty;
                        foreach (var line in output.Split(new[] { '\r', '\n' }, StringSplitOptions.RemoveEmptyEntries))
                        {
                            AppendLog(line);
                        }
                    }
                    else
                    {
                        AppendLog(resultJson);
                    }
                }
                catch (JsonException)
                {
                    AppendLog(resultJson ?? "(no result)");
                }

                // After steps complete, prompt and reboot (unless in test mode)
                if (_testMode)
                {
                    AppendLog("Test Mode enabled — no reboot will be performed. Actions were simulated.");
                    CheckStatusButton.IsEnabled = true;
                }
                else
                {
                    var mbResult = MessageBox.Show("Fix applied. System will reboot now.", "Reboot Required", MessageBoxButton.OKCancel, MessageBoxImage.Information);
                    if (mbResult == MessageBoxResult.OK)
                    {
                        AppendLog("Rebooting system now...");
                        // Use shutdown command to reboot immediately
                        var shutdownScript = "shutdown /r /t 0 /f";
                        await _psService.RunAsync(shutdownScript);
                    }
                    else
                    {
                        AppendLog("Reboot canceled by user.");
                        // Re-enable buttons if user canceled
                        CheckStatusButton.IsEnabled = true;
                    }
                }
            }
            catch (Exception ex)
            {
                AppendLog($"Error during remediation: {ex.Message}");
                CheckStatusButton.IsEnabled = true;
            }
        }

        private async void ResumeProtectionButton_Click(object? sender, RoutedEventArgs e)
        {
            ResumeProtectionButton.IsEnabled = false;
            AppendLog("Resuming BitLocker protection on C:...");

            try
            {
                var script = "Resume-BitLocker -MountPoint 'C:' | ConvertTo-Json -Compress";
                var resultJson = await _psService.RunAsync(script);

                try
                {
                    using var doc = JsonDocument.Parse(resultJson ?? string.Empty);
                    var root = doc.RootElement;

                    int exitCode = 0;
                    if (root.TryGetProperty("ExitCode", out var exitProp) && exitProp.ValueKind == JsonValueKind.Number)
                        exitCode = exitProp.GetInt32();

                    var output = string.Empty;
                    if (root.TryGetProperty("Output", out var outProp))
                        output = outProp.GetString() ?? string.Empty;

                    if (!string.IsNullOrWhiteSpace(output))
                    {
                        foreach (var line in output.Split(new[] { '\r', '\n' }, StringSplitOptions.RemoveEmptyEntries))
                            AppendLog(line);
                    }

                    if (exitCode == 0)
                    {
                        AppendLog("Resume-BitLocker completed successfully.");
                        ResumeProtectionButton.IsEnabled = false;
                        // Refresh status
                        await CheckStatusAsync();
                    }
                    else
                    {
                        AppendLog($"Resume-BitLocker failed. ExitCode: {exitCode}");
                        ResumeProtectionButton.IsEnabled = true;
                    }
                }
                catch (JsonException)
                {
                    AppendLog(resultJson ?? "(no result)");
                    ResumeProtectionButton.IsEnabled = true;
                }
            }
            catch (Exception ex)
            {
                AppendLog($"Error resuming protection: {ex.Message}");
                ResumeProtectionButton.IsEnabled = true;
            }
        }

        private void AppendLog(string message)
        {
            var ts = DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss");
            StatusLogTextBox.AppendText($"[{ts}] {message}{Environment.NewLine}");
            StatusLogTextBox.ScrollToEnd();
        }

        private Task<string> RunPowerShellAsync(string command)
        {
            return Task.Run(() =>
            {
                try
                {
                    var psi = new ProcessStartInfo
                    {
                        FileName = "powershell.exe",
                        Arguments = $"-NoProfile -NonInteractive -Command \"{command}\"",
                        RedirectStandardOutput = true,
                        RedirectStandardError = true,
                        UseShellExecute = false,
                        CreateNoWindow = true,
                        StandardOutputEncoding = Encoding.UTF8,
                        StandardErrorEncoding = Encoding.UTF8
                    };

                    using var proc = Process.Start(psi);
                    if (proc == null)
                        throw new InvalidOperationException("Failed to start PowerShell process.");

                    var output = proc.StandardOutput.ReadToEnd();
                    var error = proc.StandardError.ReadToEnd();

                    proc.WaitForExit();

                    if (!string.IsNullOrWhiteSpace(error))
                    {
                        Dispatcher.Invoke(() => AppendLog($"PowerShell error: {error.Trim()}"));
                    }

                    return output?.Trim() ?? string.Empty;
                }
                catch (Exception ex)
                {
                    Dispatcher.Invoke(() => AppendLog($"PowerShell execution failed: {ex.Message}"));
                    return string.Empty;
                }
            });
        }
    }
}
