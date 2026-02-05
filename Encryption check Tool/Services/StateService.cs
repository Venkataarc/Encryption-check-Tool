using System;
using Microsoft.Win32;

namespace Encryption_check_Tool.Services
{
    /// <summary>
    /// Simple state persistence in HKLM to track whether the tool has applied a fix.
    /// Stores a DWORD value named "FixApplied" under HKLM\Software\BitLockerFixTool.
    /// </summary>
    public class StateService
    {
        private const string SubKey = "SOFTWARE\\BitLockerFixTool";
        private const string ValueName = "FixApplied";
        private const string ResumeValueName = "ResumeAllowed";
        private const string FixAppliedTimeName = "FixAppliedTime";

        /// <summary>
        /// Returns true when this appears to be the first run (no marker present or marker = 0).
        /// Returns false when the registry marker indicates the fix was applied previously.
        /// If registry access fails, conservatively returns true (treat as first run).
        /// </summary>
        public bool IsFirstRun()
        {
            try
            {
                using var key = Registry.LocalMachine.OpenSubKey(SubKey, writable: false);
                if (key == null)
                    return true; // no key => first run

                var value = key.GetValue(ValueName);
                if (value == null)
                    return true;

                // Accept numeric or string representations
                if (value is int intVal)
                    return intVal == 0;

                if (int.TryParse(value.ToString(), out var parsed))
                    return parsed == 0;

                return true;
            }
            catch
            {
                // If we cannot read registry (insufficient rights), treat as first run so UI can proceed safely.
                return true;
            }
        }

        /// <summary>
        /// Returns the DateTime (UTC) when the fix was applied, or null if not present.
        /// </summary>
        public DateTime? GetFixAppliedTimeUtc()
        {
            try
            {
                using var key = Registry.LocalMachine.OpenSubKey(SubKey, writable: false);
                if (key == null) return null;
                var value = key.GetValue(FixAppliedTimeName);
                if (value == null) return null;
                if (value is long l) return new DateTime(l, DateTimeKind.Utc);
                if (long.TryParse(value.ToString(), out var parsed)) return new DateTime(parsed, DateTimeKind.Utc);
                return null;
            }
            catch
            {
                return null;
            }
        }

        /// <summary>
        /// Returns true if the system boot time is after the fix-applied timestamp (i.e., the device rebooted since fix).
        /// </summary>
        public bool HasRebootedSinceFix()
        {
            try
            {
                var fixTime = GetFixAppliedTimeUtc();
                if (!fixTime.HasValue) return false;

                // Compute system boot time using Environment.TickCount64 (milliseconds since boot)
                var bootTimeUtc = DateTime.UtcNow - TimeSpan.FromMilliseconds(Environment.TickCount64);
                return bootTimeUtc > fixTime.Value;
            }
            catch
            {
                return false;
            }
        }

        /// <summary>
        /// Marks that the fix was applied by writing a DWORD value 1 to HKLM\Software\BitLockerFixTool\FixApplied.
        /// Returns true on success, false on failure.
        /// </summary>
        public bool MarkFixApplied()
        {
            try
            {
                using var key = Registry.LocalMachine.CreateSubKey(SubKey);
                if (key == null)
                    return false;
                key.SetValue(ValueName, 1, RegistryValueKind.DWord);
                // Ensure resume is not allowed until after reboot and next launch
                key.SetValue(ResumeValueName, 0, RegistryValueKind.DWord);
                return true;
            }
            catch
            {
                return false;
            }
        }

        /// <summary>
        /// Returns true if the fix marker is present indicating Apply Fix already ran.
        /// </summary>
        public bool HasAppliedFix()
        {
            try
            {
                using var key = Registry.LocalMachine.OpenSubKey(SubKey, writable: false);
                if (key == null) return false;
                var value = key.GetValue(ValueName);
                if (value == null) return false;
                if (value is int i) return i != 0;
                if (int.TryParse(value.ToString(), out var parsed)) return parsed != 0;
                return false;
            }
            catch
            {
                return false;
            }
        }

        /// <summary>
        /// Returns true when resume protection is allowed (set after reboot & second launch).
        /// </summary>
        public bool IsResumeAllowed()
        {
            try
            {
                using var key = Registry.LocalMachine.OpenSubKey(SubKey, writable: false);
                if (key == null) return false;
                var value = key.GetValue(ResumeValueName);
                if (value == null) return false;
                if (value is int i) return i != 0;
                if (int.TryParse(value.ToString(), out var parsed)) return parsed != 0;
                return false;
            }
            catch
            {
                return false;
            }
        }

        /// <summary>
        /// Marks resume as allowed. Intended to be called on application start after reboot.
        /// </summary>
        public bool AllowResume()
        {
            try
            {
                using var key = Registry.LocalMachine.CreateSubKey(SubKey);
                if (key == null) return false;
                key.SetValue(ResumeValueName, 1, RegistryValueKind.DWord);
                return true;
            }
            catch
            {
                return false;
            }
        }
    }
}
