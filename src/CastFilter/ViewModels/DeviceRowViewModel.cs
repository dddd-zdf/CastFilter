using System;
using System.Collections.Generic;
using System.Linq;
using CastFilter.Models;

namespace CastFilter.ViewModels;

public sealed class DeviceRowViewModel : ObservableObject
{
    private readonly Action<DeviceRowViewModel, bool> _onToggleRequested;
    private bool _isBlockedDesired;

    public DeviceRowViewModel(
        string id,
        string name,
        string? model,
        string? manufacturer,
        MacAddress? mac,
        IReadOnlyList<string> ipAddresses,
        IReadOnlyCollection<CastProtocol> protocols,
        bool isOnline,
        bool isLocalHost,
        bool isRoutedBehindGateway,
        bool isBlockedDesired,
        bool isBlockedInKernel,
        Action<DeviceRowViewModel, bool> onToggleRequested)
    {
        Id = id;
        Name = string.IsNullOrWhiteSpace(name) ? (mac?.ToString() ?? "Unknown Device") : name;
        Model = model;
        Manufacturer = manufacturer;
        Mac = mac;
        IpAddresses = ipAddresses;
        Protocols = [.. protocols.OrderBy(p => p)];
        ProtocolLabels = [.. Protocols.Select(p => p.ToDisplayLabel()).Distinct()];
        IsOnline = isOnline;
        IsLocalHost = isLocalHost;
        IsRoutedBehindGateway = isRoutedBehindGateway;
        _isBlockedDesired = isBlockedDesired;
        IsBlockedInKernel = isBlockedInKernel;
        _onToggleRequested = onToggleRequested;
    }

    public string Id { get; }
    public string Name { get; }
    public string? Model { get; }
    public string? Manufacturer { get; }
    public MacAddress? Mac { get; }
    public IReadOnlyList<string> IpAddresses { get; }
    public IReadOnlyList<CastProtocol> Protocols { get; }
    public IReadOnlyList<string> ProtocolLabels { get; }
    public bool IsOnline { get; }
    public bool IsLocalHost { get; }
    public bool IsRoutedBehindGateway { get; }
    public bool IsBlockedInKernel { get; }

    public bool IsBlockedDesired
    {
        get => _isBlockedDesired;
        set
        {
            if (_isBlockedDesired == value)
            {
                return;
            }
            _isBlockedDesired = value;
            OnPropertyChanged();
            _onToggleRequested(this, value);
        }
    }

    public bool CanToggleBlock => Mac.HasValue && !IsLocalHost && !IsRoutedBehindGateway;

    public string MacDisplay => Mac?.ToString() ?? "Resolving MAC...";

    public string IpDisplay
    {
        get
        {
            if (IpAddresses.Count == 0)
            {
                return "—";
            }

            var primary = IpAddresses.FirstOrDefault(ip => !ip.Contains(':')) ?? IpAddresses[0];
            return IpAddresses.Count == 1
                ? primary
                : $"{primary} (+{IpAddresses.Count - 1})";
        }
    }

    public string IpTooltip => IpAddresses.Count > 0 ? string.Join(Environment.NewLine, IpAddresses) : "No IP addresses";

    public string SubtitleDisplay
    {
        get
        {
            var parts = new List<string>();
            if (!string.IsNullOrWhiteSpace(Model)) parts.Add(Model);
            if (!string.IsNullOrWhiteSpace(Manufacturer) &&
                !string.Equals(Manufacturer, Model, StringComparison.OrdinalIgnoreCase))
            {
                parts.Add(Manufacturer);
            }
            return parts.Count > 0 ? string.Join(" · ", parts) : "Network Cast Target";
        }
    }

    public string StatusBadgeText
    {
        get
        {
            if (IsLocalHost) return "This PC (Protected)";
            if (IsRoutedBehindGateway) return "Behind Router — Cannot MAC-Block";
            if (!Mac.HasValue) return "Waiting for MAC";
            if (IsBlockedDesired && !IsBlockedInKernel) return "Pending Block";
            if (!IsBlockedDesired && IsBlockedInKernel) return "Pending Unblock";
            if (IsBlockedInKernel) return "Blocked in Windows";
            return IsOnline ? "Online" : "Idle";
        }
    }

    public string BlockTooltip
    {
        get
        {
            if (IsLocalHost) return "This is one of your own PC's network adapters.";
            if (IsRoutedBehindGateway) return "This device sits behind a router/VLAN; its L2 MAC is your router's MAC.";
            if (!Mac.HasValue) return "Waiting for ARP to resolve this device's physical MAC address.";
            return "Toggle Layer 2 MAC block for this device.";
        }
    }

    public bool IsPendingChange => IsBlockedDesired != IsBlockedInKernel;
}
