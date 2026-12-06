using System.Collections.ObjectModel;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using WindowsCleaner.App.Helpers;
using WindowsCleaner.App.Services;
using WindowsCleaner.Core.Logging;

namespace WindowsCleaner.App.ViewModels;

public sealed class AuditLogItemViewModel : ObservableObject
{
    public AuditLogItemViewModel(AuditLogHeader header)
    {
        Header = header ?? throw new ArgumentNullException(nameof(header));
        FilePath = header.FilePath;
        FileName = header.FileName;
        IsDryRun = header.IsDryRun;
        TotalBytesFreed = header.TotalBytesFreed;
        SucceededCount = header.SucceededCount;
        SkippedCount = header.SkippedCount;
        FailedCount = header.FailedCount;

        TimestampText = header.TimestampUtc.ToLocalTime().ToString("dd MMM yyyy HH:mm:ss", CultureInfo.InvariantCulture);
        ModeBadgeText = header.IsDryRun
            ? LocalizationService.Current.Get("Str_Audit_ModeDryRun", "SIMULASI")
            : LocalizationService.Current.Get("Str_Audit_ModeReal", "PEMBERSIHAN");
        BytesFreedText = ByteSizeFormatter.Format(header.TotalBytesFreed);
        BytesFreedLabel = header.IsDryRun
            ? LocalizationService.Current.Get("Str_Audit_FreedLabelDryRun", "Perkiraan bebas")
            : LocalizationService.Current.Get("Str_Audit_FreedLabelReal", "Ruang dibebaskan");
        CountsSummaryText = LocalizationService.Current.Format(
            "Str_Audit_CountsSummaryFmt",
            header.SucceededCount,
            header.SkippedCount,
            header.FailedCount);
    }

    public AuditLogHeader Header { get; }
    public string FilePath { get; }
    public string FileName { get; }
    public bool IsDryRun { get; }
    public long TotalBytesFreed { get; }
    public int SucceededCount { get; }
    public int SkippedCount { get; }
    public int FailedCount { get; }

    public string TimestampText { get; }
    public string ModeBadgeText { get; }
    public string BytesFreedText { get; }
    public string BytesFreedLabel { get; }
    public string CountsSummaryText { get; }
}

public sealed class AuditLogViewModel : ObservableObject
{
    private readonly JsonAuditLogger _auditLogger;
    private readonly Action<string> _openFileAction;
    private readonly Action? _openCleaningAction;

    private bool _isLoading;
    private string _errorMessage = string.Empty;
    private string _statusMessage = string.Empty;

    public AuditLogViewModel(
        JsonAuditLogger auditLogger,
        Action<string>? openFileAction = null,
        Action? openCleaningAction = null)
    {
        _auditLogger = auditLogger ?? throw new ArgumentNullException(nameof(auditLogger));
        _openFileAction = openFileAction ?? OpenWithShell;
        _openCleaningAction = openCleaningAction;

        Logs = new ObservableCollection<AuditLogItemViewModel>();
        RefreshCommand = new RelayCommand(Refresh, () => !IsLoading);
        OpenLogFileCommand = new RelayCommand(
            param => OpenLogFile(param as AuditLogItemViewModel),
            param => param is AuditLogItemViewModel);
        OpenLogFolderCommand = new RelayCommand(OpenLogFolder);
        GoToCleaningCommand = new RelayCommand(() => _openCleaningAction?.Invoke(), () => _openCleaningAction != null);

        Refresh();
    }

    public ObservableCollection<AuditLogItemViewModel> Logs { get; }

    public RelayCommand RefreshCommand { get; }
    public RelayCommand OpenLogFileCommand { get; }
    public RelayCommand OpenLogFolderCommand { get; }
    public RelayCommand GoToCleaningCommand { get; }

    public string LogDirectory => _auditLogger.LogDirectory;

    public bool IsLoading
    {
        get => _isLoading;
        private set
        {
            if (SetProperty(ref _isLoading, value))
            {
                RefreshCommand.RaiseCanExecuteChanged();
                OnPropertyChanged(nameof(ShowEmptyState));
            }
        }
    }

    public string ErrorMessage
    {
        get => _errorMessage;
        private set
        {
            if (SetProperty(ref _errorMessage, value))
            {
                OnPropertyChanged(nameof(HasError));
                OnPropertyChanged(nameof(ShowEmptyState));
            }
        }
    }

    public bool HasError => !string.IsNullOrWhiteSpace(_errorMessage);

    public string StatusMessage
    {
        get => _statusMessage;
        private set
        {
            if (SetProperty(ref _statusMessage, value))
            {
                OnPropertyChanged(nameof(HasStatusMessage));
            }
        }
    }

    public bool HasStatusMessage => !string.IsNullOrWhiteSpace(_statusMessage);
    public bool HasLogs => Logs.Count > 0;
    public bool ShowEmptyState => !IsLoading && !HasError && Logs.Count == 0;
    public string LogCountText =>
        LocalizationService.Current.Format("Str_Audit_CountFmt", Logs.Count.ToString("N0", CultureInfo.InvariantCulture));

    public void Refresh()
    {
        IsLoading = true;
        ErrorMessage = string.Empty;
        try
        {
            var headers = _auditLogger.ListLogs();
            Logs.Clear();
            foreach (var header in headers)
            {
                Logs.Add(new AuditLogItemViewModel(header));
            }
        }
        catch (Exception ex)
        {
            ErrorMessage = $"Gagal membaca riwayat log audit: {ex.Message}";
        }
        finally
        {
            IsLoading = false;
            OnPropertyChanged(nameof(HasLogs));
            OnPropertyChanged(nameof(ShowEmptyState));
            OnPropertyChanged(nameof(LogCountText));
        }
    }

    private void OpenLogFile(AuditLogItemViewModel? item)
    {
        if (item == null)
        {
            return;
        }

        ErrorMessage = string.Empty;
        if (!File.Exists(item.FilePath))
        {
            Refresh();
            ErrorMessage = $"Berkas log tidak ditemukan di disk: {item.FilePath}";
            return;
        }

        try
        {
            _openFileAction(item.FilePath);
            StatusMessage = $"Membuka log audit: {item.FileName}";
        }
        catch (Exception ex)
        {
            ErrorMessage = $"Gagal membuka berkas log '{item.FileName}': {ex.Message}";
        }
    }

    private void OpenLogFolder()
    {
        ErrorMessage = string.Empty;
        try
        {
            Directory.CreateDirectory(_auditLogger.LogDirectory);
            _openFileAction(_auditLogger.LogDirectory);
            StatusMessage = $"Membuka folder log: {_auditLogger.LogDirectory}";
        }
        catch (Exception ex)
        {
            ErrorMessage = $"Gagal membuka folder log: {ex.Message}";
        }
    }

    private static void OpenWithShell(string path)
    {
        Process.Start(new ProcessStartInfo
        {
            FileName = path,
            UseShellExecute = true
        });
    }
}
