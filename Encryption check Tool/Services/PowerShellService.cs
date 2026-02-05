using System;
using System.IO;
using System.Diagnostics;
using System.Text;
using System.Threading.Tasks;

namespace Encryption_check_Tool.Services
{
    /// <summary>
    /// Runs PowerShell scripts with elevation and captures output safely.
    /// The implementation elevates the PowerShell process (will prompt UAC) and
    /// captures output by writing it to a temporary file from the elevated process.
    /// This allows capturing output while running with administrator privileges.
    /// </summary>
    public class PowerShellService
    {
        /// <summary>
        /// Executes the provided PowerShell script string in an elevated PowerShell
        /// process and returns the captured output (and errors) as a string.
        /// The returned string is a JSON object with two properties: ExitCode and Output.
        /// Example: {"ExitCode":0,"Output":"..."}
        /// </summary>
        /// <param name="script">PowerShell script body to execute (not wrapped).</param>
        /// <param name="timeoutMs">Timeout in milliseconds to wait for the elevated process. Default 2 minutes.</param>
        public async Task<string> RunAsync(string script, int timeoutMs = 120_000)
        {
            if (string.IsNullOrWhiteSpace(script))
                throw new ArgumentException("Script must not be empty.", nameof(script));

            // Create a safe temporary folder for the wrapper script and output
            var tempRoot = Path.Combine(Path.GetTempPath(), "BitLockerFixTool");
            var workDir = Path.Combine(tempRoot, Guid.NewGuid().ToString("N"));
            Directory.CreateDirectory(workDir);

            var scriptPath = Path.Combine(workDir, "wrapper.ps1");
            var outputPath = Path.Combine(workDir, "output.json");

            // Build a wrapper script that executes the user's script, captures output and errors,
            // and writes a compact JSON result to a file. We set ErrorActionPreference to Stop so
            // exceptions are caught by the catch block.
            var wrapper = $@"try {{
    $ErrorActionPreference = 'Stop'

    # Execute provided script block and capture all output and errors
    $result = & {{
{script}
    }} 2>&1 | Out-String
    $status = 0
}} catch {{
    $result = $_.Exception.ToString() + '\n' + ($_.InvocationInfo | Out-String)
    $status = 1
}}

# Export structured result as JSON so the caller can parse it reliably
@{{ ExitCode = $status; Output = $result }} | ConvertTo-Json -Compress | Out-File -FilePath '{outputPath}' -Encoding utf8
exit $status
";

            await File.WriteAllTextAsync(scriptPath, wrapper, Encoding.UTF8).ConfigureAwait(false);

            return await Task.Run(() =>
            {
                try
                {
                    var psi = new ProcessStartInfo
                    {
                        FileName = "powershell.exe",
                        Arguments = $"-NoProfile -ExecutionPolicy Bypass -File \"{scriptPath}\"",
                        UseShellExecute = true, // required for Verb = runas (elevation)
                        Verb = "runas",
                        CreateNoWindow = true,
                        WindowStyle = ProcessWindowStyle.Hidden
                    };

                    using var proc = Process.Start(psi);
                    if (proc == null)
                        throw new InvalidOperationException("Failed to start elevated PowerShell process.");

                    var finished = proc.WaitForExit(timeoutMs);
                    if (!finished)
                    {
                        try { proc.Kill(); } catch { }
                        throw new TimeoutException("Elevated PowerShell process timed out.");
                    }

                    // Read output file written by the elevated process
                    if (!File.Exists(outputPath))
                    {
                        // No output file; attempt to return a simple status message
                        return $"{{\"ExitCode\":{proc.ExitCode},\"Output\":\"No output file created.\"}}";
                    }

                    var content = File.ReadAllText(outputPath, Encoding.UTF8);
                    return content ?? string.Empty;
                }
                catch (System.ComponentModel.Win32Exception wex)
                {
                    // This is commonly thrown when the user declines the UAC elevation prompt
                    return $"{{\"ExitCode\":-1,\"Output\":\"Elevation failed or was canceled: {EscapeJsonString(wex.Message)}\"}}";
                }
                catch (Exception ex)
                {
                    return $"{{\"ExitCode\":-1,\"Output\":\"{EscapeJsonString(ex.Message)}\"}}";
                }
                finally
                {
                    // Cleanup temporary files and directory where possible
                    try
                    {
                        if (File.Exists(scriptPath)) File.Delete(scriptPath);
                        if (File.Exists(outputPath)) File.Delete(outputPath);
                        if (Directory.Exists(workDir)) Directory.Delete(workDir, true);
                    }
                    catch
                    {
                        // Best effort cleanup; ignore exceptions here
                    }
                }
            }).ConfigureAwait(false);
        }

        private static string EscapeJsonString(string s)
        {
            if (s == null) return string.Empty;
            return s.Replace("\\", "\\\\").Replace("\"", "\\\"").Replace("\r", "\\r").Replace("\n", "\\n");
        }
    }
}
