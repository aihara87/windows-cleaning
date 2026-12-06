using System.ComponentModel;
using System.Diagnostics;
using System.Security.Principal;
using System.Windows;

namespace WindowsCleaner.App.Services;

public interface IElevationService
{
    bool IsElevated { get; }
    bool TryRestartAsAdministrator(out string? errorMessage);
}

public sealed class ElevationService : IElevationService
{
    private const int ErrorCancelledByUser = 1223;

    public bool IsElevated
    {
        get
        {
            try
            {
                using var identity = WindowsIdentity.GetCurrent();
                var principal = new WindowsPrincipal(identity);
                return principal.IsInRole(WindowsBuiltInRole.Administrator);
            }
            catch
            {
                return false;
            }
        }
    }

    public bool TryRestartAsAdministrator(out string? errorMessage)
    {
        errorMessage = null;
        if (IsElevated)
        {
            return true;
        }

        string? exePath = Environment.ProcessPath;
        if (string.IsNullOrWhiteSpace(exePath))
        {
            errorMessage = "Lokasi berkas aplikasi tidak ditemukan untuk elevasi Administrator.";
            return false;
        }

        try
        {
            var startInfo = new ProcessStartInfo
            {
                FileName = exePath,
                UseShellExecute = true,
                Verb = "runas"
            };

            Process.Start(startInfo);
            Application.Current?.Shutdown();
            return true;
        }
        catch (Win32Exception ex) when (ex.NativeErrorCode == ErrorCancelledByUser)
        {
            errorMessage = "Permintaan hak Administrator (UAC) dibatalkan oleh pengguna.";
            return false;
        }
        catch (Exception ex)
        {
            errorMessage = $"Gagal memulai ulang sebagai Administrator: {ex.Message}";
            return false;
        }
    }
}
