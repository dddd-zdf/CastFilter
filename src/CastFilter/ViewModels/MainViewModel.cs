using System;
using System.Collections.Generic;
using System.Collections.ObjectModel;
using System.Linq;
using System.Threading.Tasks;
using System.Windows;
using CastFilter.Discovery;
using CastFilter.Elevation;
using CastFilter.Models;
using CastFilter.Network;
using CastFilter.Storage;

namespace CastFilter.ViewModels;

public enum DeviceFilterTab
{
    All,
    Blocked,
    Allowed
}

public sealed class MainViewModel : ObservableObject, IDisposable
{
    private readonly PolicyStore _policyStore;
    private readonly MacResolver _macResolver;
    private readonly DeviceRegistry _registry;
    private readonly MdnsScanner _mdnsScanner;
    private readonly SsdpScanner _ssdpScanner;
    private readonly ElevationRunner _elevationRunner;

    private readonly Dictionary<string, BlockEntry> _desiredBlocked = new(StringComparer.OrdinalIgnoreCase);
    private HashSet<string> _appliedMacs = new(StringComparer.OrdinalIgnoreCase);
    private AppliedState _appliedState;

    private string _searchText = string.Empty;
    private DeviceFilterTab _activeTab = DeviceFilterTab.All;
    private bool _isScanning;
    private bool _isBusy;
    private string _statusMessage = "Scanning local network for casting devices...";

    public MainViewModel()
    {
        _policyStore = new PolicyStore();
        _macResolver = new MacResolver();
        _registry = new DeviceRegistry(_macResolver);
        _mdnsScanner = new MdnsScanner(_registry.Ingest);
        _ssdpScanner = new SsdpScanner(_registry.Ingest);
        _elevationRunner = new ElevationRunner();

        var savedPolicy = _policyStore.LoadPolicy();
        foreach (var entry in savedPolicy.BlockedDevices)
        {
            if (MacAddress.TryParse(entry.Mac, out var mac))
            {
                entry.Mac = mac.ToString();
                _desiredBlocked[entry.Mac] = entry;
            }
        }

        _appliedState = _policyStore.LoadAppliedState();
        foreach (var macStr in _appliedState.BlockedMacs)
        {
            if (MacAddress.TryParse(macStr, out var mac))
            {
                _appliedMacs.Add(mac.ToString());
            }
        }

        ScanCommand = new AsyncRelayCommand(ScanAsync, () => !IsBusy);
        ApplyRulesCommand = new AsyncRelayCommand(ApplyRulesAsync, () => !IsBusy && HasPendingChanges);
        DiscardChangesCommand = new RelayCommand(DiscardChanges, () => !IsBusy && HasPendingChanges);
        VerifyRulesCommand = new AsyncRelayCommand(VerifyRulesAsync, () => !IsBusy);
        ResetAllRulesCommand = new AsyncRelayCommand(ResetAllRulesAsync, () => !IsBusy);

        _registry.DevicesChanged += OnRegistryDevicesChanged;
        RebuildRows();
    }

    public ObservableCollection<DeviceRowViewModel> VisibleDevices { get; } = [];

    public AsyncRelayCommand ScanCommand { get; }
    public AsyncRelayCommand ApplyRulesCommand { get; }
    public RelayCommand DiscardChangesCommand { get; }
    public AsyncRelayCommand VerifyRulesCommand { get; }
    public AsyncRelayCommand ResetAllRulesCommand { get; }

    public bool IsAlreadyElevated => ElevationRunner.IsCurrentlyElevated();

    public string SearchText
    {
        get => _searchText;
        set
        {
            if (SetProperty(ref _searchText, value))
            {
                RebuildRows();
            }
        }
    }

    public DeviceFilterTab ActiveTab
    {
        get => _activeTab;
        set
        {
            if (SetProperty(ref _activeTab, value))
            {
                OnPropertyChanged(nameof(IsAllTab));
                OnPropertyChanged(nameof(IsBlockedTab));
                OnPropertyChanged(nameof(IsAllowedTab));
                RebuildRows();
            }
        }
    }

    public bool IsAllTab
    {
        get => ActiveTab == DeviceFilterTab.All;
        set { if (value) ActiveTab = DeviceFilterTab.All; }
    }

    public bool IsBlockedTab
    {
        get => ActiveTab == DeviceFilterTab.Blocked;
        set { if (value) ActiveTab = DeviceFilterTab.Blocked; }
    }

    public bool IsAllowedTab
    {
        get => ActiveTab == DeviceFilterTab.Allowed;
        set { if (value) ActiveTab = DeviceFilterTab.Allowed; }
    }

    public bool IsScanning
    {
        get => _isScanning;
        private set => SetProperty(ref _isScanning, value);
    }

    public bool IsBusy
    {
        get => _isBusy;
        private set
        {
            if (SetProperty(ref _isBusy, value))
            {
                ScanCommand.RaiseCanExecuteChanged();
                ApplyRulesCommand.RaiseCanExecuteChanged();
                DiscardChangesCommand.RaiseCanExecuteChanged();
                VerifyRulesCommand.RaiseCanExecuteChanged();
                ResetAllRulesCommand.RaiseCanExecuteChanged();
            }
        }
    }

    public string StatusMessage
    {
        get => _statusMessage;
        private set => SetProperty(ref _statusMessage, value);
    }

    public int PendingChangesCount
    {
        get
        {
            int additions = _desiredBlocked.Keys.Count(k => !_appliedMacs.Contains(k));
            int removals = _appliedMacs.Count(k => !_desiredBlocked.ContainsKey(k));
            return additions + removals;
        }
    }

    public bool HasPendingChanges => PendingChangesCount > 0;

    public string PendingSummaryText =>
        PendingChangesCount == 1
            ? "1 pending change ready to apply to Windows"
            : $"{PendingChangesCount} pending changes ready to apply to Windows";

    public string ProtectionHeadline =>
        _appliedMacs.Count > 0
            ? $"Protection Active — {_appliedMacs.Count} {(_appliedMacs.Count == 1 ? "device" : "devices")} blocked in Windows"
            : "No Active Windows Blocks";

    public bool IsProtectionActive => _appliedMacs.Count > 0;

    public bool HasNoVisibleDevices => VisibleDevices.Count == 0;

    public void StartDiscovery()
    {
        _mdnsScanner.Start();
        _ssdpScanner.Start();
        _ = ScanAsync();
    }

    public (bool Success, string? Error) TryAddManualBlock(string macInput, string labelInput)
    {
        if (!MacAddress.TryParse(macInput, out var mac))
        {
            return (false, "Enter a valid 6-byte MAC address (e.g. AA:BB:CC:DD:EE:FF).");
        }

        var guard = _macResolver.CaptureSnapshot();
        var validation = MacSafetyValidator.ValidateForBlocking(mac, guard.LocalMacs, guard.GatewayMacs);
        if (!validation.IsAllowed)
        {
            return (false, validation.Reason);
        }

        string canonical = mac.ToString();
        string label = string.IsNullOrWhiteSpace(labelInput) ? $"Manual ({canonical})" : labelInput.Trim();

        _desiredBlocked[canonical] = new BlockEntry
        {
            Mac = canonical,
            Label = label,
            Protocols = [CastProtocol.Manual],
            AddedUtc = DateTimeOffset.UtcNow
        };

        SaveCurrentPolicy();
        NotifyPolicyChanged();
        RebuildRows();
        StatusMessage = $"Queued {label} ({canonical}) — click Apply Rules to enforce in Windows.";
        return (true, null);
    }

    private async Task ScanAsync()
    {
        IsScanning = true;
        try
        {
            _registry.RefreshGuardSnapshot();
            await Task.WhenAll(_mdnsScanner.ScanNowAsync(), _ssdpScanner.ScanNowAsync());
            await Task.Delay(700);
            RebuildRows();
            StatusMessage = $"Scan complete. Found {VisibleDevices.Count} {(VisibleDevices.Count == 1 ? "entry" : "entries")}.";
        }
        finally
        {
            IsScanning = false;
        }
    }

    private async Task ApplyRulesAsync()
    {
        IsBusy = true;
        StatusMessage = IsAlreadyElevated
            ? "Applying persistent Layer 2 MAC rules to Windows..."
            : "Waiting for Windows Administrator approval (UAC)...";

        try
        {
            var policy = BuildCurrentPolicy();
            _policyStore.SavePolicy(policy);

            var result = await _elevationRunner.ApplyPolicyAsync(policy);
            if (!result.Success || result.State == null)
            {
                StatusMessage = $"Apply failed: {result.ErrorMessage ?? "Unknown error."}";
                MessageBox.Show(
                    result.ErrorMessage ?? "Failed to apply Windows Filtering Platform rules.",
                    "CastFilter",
                    MessageBoxButton.OK,
                    MessageBoxImage.Warning);
                return;
            }

            UpdateAppliedState(result.State);
            RebuildRows();
            StatusMessage = result.State.FilterCount > 0
                ? $"Applied! {result.State.BlockedMacs.Count} {(result.State.BlockedMacs.Count == 1 ? "device" : "devices")} blocked in Windows ({result.State.FilterCount} WFP rules). Safe to close CastFilter."
                : "All Windows block rules removed. Safe to close CastFilter.";
        }
        finally
        {
            IsBusy = false;
        }
    }

    private void DiscardChanges()
    {
        var previousSaved = new Dictionary<string, BlockEntry>(_desiredBlocked, StringComparer.OrdinalIgnoreCase);
        _desiredBlocked.Clear();

        foreach (var mac in _appliedMacs)
        {
            if (previousSaved.TryGetValue(mac, out var existing))
            {
                _desiredBlocked[mac] = existing;
            }
            else
            {
                _desiredBlocked[mac] = new BlockEntry
                {
                    Mac = mac,
                    Label = $"Blocked Device ({mac})",
                    Protocols = [CastProtocol.Manual],
                    AddedUtc = DateTimeOffset.UtcNow
                };
            }
        }

        SaveCurrentPolicy();
        NotifyPolicyChanged();
        RebuildRows();
        StatusMessage = "Discarded pending changes.";
    }

    private async Task VerifyRulesAsync()
    {
        IsBusy = true;
        StatusMessage = IsAlreadyElevated
            ? "Verifying active Windows WFP rules..."
            : "Waiting for Administrator approval to query Windows WFP...";

        try
        {
            var result = await _elevationRunner.VerifyRulesAsync();
            if (!result.Success || result.State == null)
            {
                StatusMessage = $"Verify failed: {result.ErrorMessage}";
                return;
            }

            UpdateAppliedState(result.State);
            RebuildRows();
            StatusMessage = result.State.FilterCount > 0
                ? $"Verified in Windows: {result.State.FilterCount} active WFP rules across {result.State.BlockedMacs.Count} MAC(s)."
                : "Verified in Windows: 0 active CastFilter rules.";
        }
        finally
        {
            IsBusy = false;
        }
    }

    private async Task ResetAllRulesAsync()
    {
        var confirm = MessageBox.Show(
            "Remove all CastFilter blocking rules from Windows and clear your saved blocklist?",
            "Clear All Windows Rules",
            MessageBoxButton.YesNo,
            MessageBoxImage.Question);

        if (confirm != MessageBoxResult.Yes)
        {
            return;
        }

        IsBusy = true;
        StatusMessage = "Removing all CastFilter rules from Windows...";
        try
        {
            var result = await _elevationRunner.ResetAllRulesAsync();
            if (!result.Success || result.State == null)
            {
                StatusMessage = $"Clear failed: {result.ErrorMessage}";
                MessageBox.Show(
                    result.ErrorMessage ?? "Failed to remove WFP rules.",
                    "CastFilter",
                    MessageBoxButton.OK,
                    MessageBoxImage.Warning);
                return;
            }

            _desiredBlocked.Clear();
            SaveCurrentPolicy();
            UpdateAppliedState(result.State);
            RebuildRows();
            StatusMessage = "Cleared all CastFilter rules from Windows.";
        }
        finally
        {
            IsBusy = false;
        }
    }

    private void OnDeviceRowToggled(DeviceRowViewModel row, bool shouldBlock)
    {
        if (row.Mac is not { } mac)
        {
            return;
        }

        string canonical = mac.ToString();
        if (shouldBlock)
        {
            _desiredBlocked[canonical] = new BlockEntry
            {
                Mac = canonical,
                Label = row.Name,
                Model = row.Model,
                LastKnownIp = row.IpAddresses.FirstOrDefault(),
                Protocols = [.. row.Protocols],
                AddedUtc = DateTimeOffset.UtcNow
            };
        }
        else
        {
            _desiredBlocked.Remove(canonical);
        }

        SaveCurrentPolicy();
        NotifyPolicyChanged();
        RebuildRows();
    }

    private void OnRegistryDevicesChanged()
    {
        var dispatcher = Application.Current?.Dispatcher;
        if (dispatcher == null || dispatcher.HasShutdownStarted)
        {
            return;
        }

        dispatcher.BeginInvoke(RebuildRows);
    }

    private void RebuildRows()
    {
        var liveDevices = _registry.GetSnapshot();
        var rows = new List<DeviceRowViewModel>();
        var representedMacs = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        foreach (var d in liveDevices)
        {
            string? macStr = d.Mac?.ToString();
            if (macStr != null)
            {
                representedMacs.Add(macStr);
            }

            bool isDesired = macStr != null && _desiredBlocked.ContainsKey(macStr);
            bool isKernel = macStr != null && _appliedMacs.Contains(macStr);

            if (isDesired && macStr != null && _desiredBlocked.TryGetValue(macStr, out var savedEntry))
            {
                // Keep saved label/IP fresh while visible.
                if (!string.IsNullOrWhiteSpace(d.Name)) savedEntry.Label = d.Name;
                if (!string.IsNullOrWhiteSpace(d.Model)) savedEntry.Model = d.Model;
                if (d.IpAddresses.Count > 0) savedEntry.LastKnownIp = d.IpAddresses[0];
            }

            rows.Add(new DeviceRowViewModel(
                d.Id,
                d.Name,
                d.Model,
                d.Manufacturer,
                d.Mac,
                d.IpAddresses,
                d.Protocols,
                isOnline: true,
                isLocalHost: d.IsLocalHost,
                isRoutedBehindGateway: d.IsRoutedBehindGateway,
                isBlockedDesired: isDesired,
                isBlockedInKernel: isKernel,
                onToggleRequested: OnDeviceRowToggled));
        }

        // Include blocked / pending-unblock MACs not currently heard on the wire (expected once WFP drops them!)
        var offlineMacs = new HashSet<string>(_desiredBlocked.Keys, StringComparer.OrdinalIgnoreCase);
        offlineMacs.UnionWith(_appliedMacs);

        foreach (var macStr in offlineMacs)
        {
            if (representedMacs.Contains(macStr))
            {
                continue;
            }

            if (!MacAddress.TryParse(macStr, out var mac))
            {
                continue;
            }

            _desiredBlocked.TryGetValue(macStr, out var entry);
            bool isDesired = entry != null;
            bool isKernel = _appliedMacs.Contains(macStr);

            rows.Add(new DeviceRowViewModel(
                macStr,
                entry?.Label ?? $"Blocked Device ({macStr})",
                entry?.Model,
                manufacturer: null,
                mac,
                string.IsNullOrWhiteSpace(entry?.LastKnownIp) ? [] : [entry.LastKnownIp],
                entry?.Protocols is { Count: > 0 } protos ? protos : [CastProtocol.Manual],
                isOnline: false,
                isLocalHost: false,
                isRoutedBehindGateway: false,
                isBlockedDesired: isDesired,
                isBlockedInKernel: isKernel,
                onToggleRequested: OnDeviceRowToggled));
        }

        IEnumerable<DeviceRowViewModel> filtered = rows;

        filtered = ActiveTab switch
        {
            DeviceFilterTab.Blocked => filtered.Where(r => r.IsBlockedDesired || r.IsBlockedInKernel),
            DeviceFilterTab.Allowed => filtered.Where(r => !r.IsBlockedDesired && !r.IsBlockedInKernel),
            _ => filtered
        };

        if (!string.IsNullOrWhiteSpace(SearchText))
        {
            string q = SearchText.Trim();
            filtered = filtered.Where(r =>
                r.Name.Contains(q, StringComparison.OrdinalIgnoreCase) ||
                (r.Model?.Contains(q, StringComparison.OrdinalIgnoreCase) ?? false) ||
                r.MacDisplay.Contains(q, StringComparison.OrdinalIgnoreCase) ||
                r.IpDisplay.Contains(q, StringComparison.OrdinalIgnoreCase) ||
                r.ProtocolLabels.Any(p => p.Contains(q, StringComparison.OrdinalIgnoreCase)));
        }

        var ordered = filtered
            .OrderByDescending(r => r.IsBlockedDesired || r.IsBlockedInKernel)
            .ThenByDescending(r => r.CanToggleBlock)
            .ThenBy(r => r.Name, StringComparer.OrdinalIgnoreCase)
            .ToList();

        VisibleDevices.Clear();
        foreach (var row in ordered)
        {
            VisibleDevices.Add(row);
        }

        OnPropertyChanged(nameof(HasNoVisibleDevices));
    }

    private FilterPolicy BuildCurrentPolicy() => new()
    {
        Version = 1,
        BlockedDevices = [.. _desiredBlocked.Values.OrderBy(b => b.Label, StringComparer.OrdinalIgnoreCase)]
    };

    private void SaveCurrentPolicy() => _policyStore.SavePolicy(BuildCurrentPolicy());

    private void UpdateAppliedState(AppliedState state)
    {
        _appliedState = state;
        _appliedMacs = new HashSet<string>(state.BlockedMacs, StringComparer.OrdinalIgnoreCase);
        _policyStore.SaveAppliedState(state);
        NotifyPolicyChanged();
    }

    private void NotifyPolicyChanged()
    {
        OnPropertyChanged(nameof(PendingChangesCount));
        OnPropertyChanged(nameof(HasPendingChanges));
        OnPropertyChanged(nameof(PendingSummaryText));
        OnPropertyChanged(nameof(ProtectionHeadline));
        OnPropertyChanged(nameof(IsProtectionActive));
        ApplyRulesCommand.RaiseCanExecuteChanged();
        DiscardChangesCommand.RaiseCanExecuteChanged();
    }

    public void Dispose()
    {
        _registry.DevicesChanged -= OnRegistryDevicesChanged;
        _mdnsScanner.Dispose();
        _ssdpScanner.Dispose();
    }
}
