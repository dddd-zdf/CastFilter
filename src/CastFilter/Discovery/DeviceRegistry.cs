using System;
using System.Collections.Generic;
using System.Linq;
using System.Net;
using CastFilter.Models;
using CastFilter.Network;

namespace CastFilter.Discovery;

/// <summary>
/// Thread-safe registry that deduplicates multi-protocol announcements by physical MAC (or IP) into one device row.
/// </summary>
public sealed class DeviceRegistry
{
    private readonly MacResolver _macResolver;
    private readonly List<DiscoveredDevice> _devices = [];
    private readonly object _sync = new();

    private HashSet<MacAddress> _localMacs = [];
    private HashSet<MacAddress> _gatewayMacs = [];

    public event Action? DevicesChanged;

    public DeviceRegistry(MacResolver macResolver)
    {
        _macResolver = macResolver ?? throw new ArgumentNullException(nameof(macResolver));
        RefreshGuardSnapshot();
    }

    public void RefreshGuardSnapshot()
    {
        var snapshot = _macResolver.CaptureSnapshot();
        lock (_sync)
        {
            _localMacs = snapshot.LocalMacs;
            _gatewayMacs = snapshot.GatewayMacs;

            foreach (var device in _devices)
            {
                if (device.Mac is { } mac)
                {
                    device.IsLocalHost = _localMacs.Contains(mac);
                    device.IsRoutedBehindGateway = _gatewayMacs.Contains(mac);
                }
            }
        }
    }

    public void Ingest(DeviceAnnouncement announcement)
    {
        ArgumentNullException.ThrowIfNull(announcement);

        MacAddress? resolvedMac = null;
        foreach (var ip in announcement.IpAddresses)
        {
            resolvedMac = _macResolver.ResolveMac(ip, allowActiveArp: true);
            if (resolvedMac != null)
            {
                break;
            }
        }

        if (resolvedMac == null && announcement.HintMac is { IsValidUnicastDeviceMac: true } hint)
        {
            resolvedMac = hint;
        }

        lock (_sync)
        {
            IngestLocked(announcement, resolvedMac, _localMacs, _gatewayMacs);
        }

        DevicesChanged?.Invoke();
    }

    internal DiscoveredDevice IngestForTesting(
        DeviceAnnouncement announcement,
        MacAddress? resolvedMac,
        IReadOnlySet<MacAddress> localMacs,
        IReadOnlySet<MacAddress> gatewayMacs)
    {
        lock (_sync)
        {
            return IngestLocked(announcement, resolvedMac, localMacs, gatewayMacs);
        }
    }

    private DiscoveredDevice IngestLocked(
        DeviceAnnouncement announcement,
        MacAddress? resolvedMac,
        IReadOnlySet<MacAddress> localMacs,
        IReadOnlySet<MacAddress> gatewayMacs)
    {
        var ipStrings = announcement.IpAddresses
            .Select(ip => ip.ToString())
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .ToList();

        DiscoveredDevice? match = null;

        if (resolvedMac is { } mac)
        {
            match = _devices.FirstOrDefault(d => d.Mac == mac);
        }

        match ??= _devices.FirstOrDefault(d =>
            d.IpAddresses.Any(existingIp => ipStrings.Contains(existingIp, StringComparer.OrdinalIgnoreCase)));

        if (match == null)
        {
            match = new DiscoveredDevice
            {
                Id = resolvedMac?.ToString() ?? ipStrings.FirstOrDefault() ?? announcement.InstanceId,
                Name = announcement.Name,
                Model = announcement.Model,
                Manufacturer = announcement.Manufacturer,
                Mac = resolvedMac,
                IpAddresses = ipStrings,
                LastSeenUtc = DateTimeOffset.UtcNow
            };
            match.Protocols.Add(announcement.Protocol);
            if (resolvedMac is { } newMac)
            {
                match.IsLocalHost = localMacs.Contains(newMac);
                match.IsRoutedBehindGateway = gatewayMacs.Contains(newMac);
            }

            _devices.Add(match);
            return match;
        }

        // Merge into existing device
        if (match.Mac == null && resolvedMac is { } lateMac)
        {
            match.Mac = lateMac;
            match.Id = lateMac.ToString();
            match.IsLocalHost = localMacs.Contains(lateMac);
            match.IsRoutedBehindGateway = gatewayMacs.Contains(lateMac);
        }

        match.Protocols.Add(announcement.Protocol);

        foreach (var ip in ipStrings)
        {
            if (!match.IpAddresses.Contains(ip, StringComparer.OrdinalIgnoreCase))
            {
                match.IpAddresses.Add(ip);
            }
        }

        // Prefer richer friendly names over raw IP addresses or UUIDs
        if (!string.IsNullOrWhiteSpace(announcement.Name) && !IsGenericIdentifier(announcement.Name))
        {
            if (string.IsNullOrWhiteSpace(match.Name) ||
                IsGenericIdentifier(match.Name) ||
                announcement.Protocol == CastProtocol.GoogleCast)
            {
                match.Name = announcement.Name;
            }
        }

        if (string.IsNullOrWhiteSpace(match.Model) && !string.IsNullOrWhiteSpace(announcement.Model))
        {
            match.Model = announcement.Model;
        }

        if (string.IsNullOrWhiteSpace(match.Manufacturer) && !string.IsNullOrWhiteSpace(announcement.Manufacturer))
        {
            match.Manufacturer = announcement.Manufacturer;
        }

        match.LastSeenUtc = DateTimeOffset.UtcNow;
        return match;
    }

    private static bool IsGenericIdentifier(string name) =>
        IPAddress.TryParse(name, out _) || Guid.TryParse(name, out _);

    public List<DiscoveredDevice> GetSnapshot()
    {
        lock (_sync)
        {
            return _devices.Select(d => new DiscoveredDevice
            {
                Id = d.Id,
                Name = d.Name,
                Model = d.Model,
                Manufacturer = d.Manufacturer,
                Mac = d.Mac,
                IpAddresses = [.. d.IpAddresses],
                Protocols = [.. d.Protocols],
                IsRoutedBehindGateway = d.IsRoutedBehindGateway,
                IsLocalHost = d.IsLocalHost,
                LastSeenUtc = d.LastSeenUtc
            }).ToList();
        }
    }
}
