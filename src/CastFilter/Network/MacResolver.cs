using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using CastFilter.Models;
using Windows.Win32;
using Windows.Win32.NetworkManagement.IpHelper;
using Windows.Win32.Networking.WinSock;

namespace CastFilter.Network;

public sealed class NetworkGuardSnapshot
{
    public required HashSet<MacAddress> LocalMacs { get; init; }
    public required HashSet<MacAddress> GatewayMacs { get; init; }
    public required Dictionary<IPAddress, MacAddress> NeighborTable { get; init; }
}

/// <summary>
/// Resolves LAN device MAC addresses via the Windows ARP/Neighbor table and identifies local/gateway MACs.
/// </summary>
public sealed class MacResolver
{
    private readonly ConcurrentDictionary<IPAddress, MacAddress> _cache = new();

    public NetworkGuardSnapshot CaptureSnapshot()
    {
        var localMacs = new HashSet<MacAddress>();
        var gatewayIps = new HashSet<IPAddress>();

        foreach (var nic in NetworkInterface.GetAllNetworkInterfaces())
        {
            if (nic.OperationalStatus != OperationalStatus.Up)
            {
                continue;
            }

            if (nic.NetworkInterfaceType is NetworkInterfaceType.Loopback or NetworkInterfaceType.Tunnel)
            {
                continue;
            }

            var physBytes = nic.GetPhysicalAddress().GetAddressBytes();
            if (physBytes.Length == 6)
            {
                var localMac = new MacAddress(physBytes);
                if (!localMac.IsZero && !localMac.IsBroadcast)
                {
                    localMacs.Add(localMac);
                }
            }

            try
            {
                var props = nic.GetIPProperties();
                foreach (var gw in props.GatewayAddresses)
                {
                    if (gw.Address.AddressFamily is AddressFamily.InterNetwork or AddressFamily.InterNetworkV6)
                    {
                        gatewayIps.Add(NormalizeIp(gw.Address));
                    }
                }
            }
            catch (NetworkInformationException)
            {
                // Ignore transient adapter property query failures.
            }
        }

        var neighbors = ReadNeighborTable();
        foreach (var kvp in neighbors)
        {
            _cache[kvp.Key] = kvp.Value;
        }

        var gatewayMacs = new HashSet<MacAddress>();
        foreach (var gwIp in gatewayIps)
        {
            if (neighbors.TryGetValue(gwIp, out var gwMac))
            {
                gatewayMacs.Add(gwMac);
            }
            else if (gwIp.AddressFamily == AddressFamily.InterNetwork && TrySendArp(gwIp, out var resolvedGwMac))
            {
                gatewayMacs.Add(resolvedGwMac);
                neighbors[gwIp] = resolvedGwMac;
                _cache[gwIp] = resolvedGwMac;
            }
        }

        return new NetworkGuardSnapshot
        {
            LocalMacs = localMacs,
            GatewayMacs = gatewayMacs,
            NeighborTable = neighbors
        };
    }

    public MacAddress? ResolveMac(IPAddress ip, bool allowActiveArp = true)
    {
        var normalized = NormalizeIp(ip);

        if (_cache.TryGetValue(normalized, out var cached))
        {
            return cached;
        }

        var neighbors = ReadNeighborTable();
        foreach (var kvp in neighbors)
        {
            _cache[kvp.Key] = kvp.Value;
        }

        if (_cache.TryGetValue(normalized, out cached))
        {
            return cached;
        }

        if (allowActiveArp && normalized.AddressFamily == AddressFamily.InterNetwork && TrySendArp(normalized, out var arpMac))
        {
            _cache[normalized] = arpMac;
            return arpMac;
        }

        return null;
    }

    private static IPAddress NormalizeIp(IPAddress ip)
    {
        if (ip.IsIPv4MappedToIPv6)
        {
            return ip.MapToIPv4();
        }

        if (ip.AddressFamily == AddressFamily.InterNetworkV6 && ip.ScopeId != 0)
        {
            return new IPAddress(ip.GetAddressBytes());
        }

        return ip;
    }

    private static unsafe Dictionary<IPAddress, MacAddress> ReadNeighborTable()
    {
        var map = new Dictionary<IPAddress, MacAddress>();
        MIB_IPNET_TABLE2* table = null;

        try
        {
            var err = PInvoke.GetIpNetTable2(ADDRESS_FAMILY.AF_UNSPEC, &table);
            if (err != 0 || table == null)
            {
                return map;
            }

            uint count = table->NumEntries;
            var rows = table->Table.AsSpan((int)count);

            for (int i = 0; i < rows.Length; i++)
            {
                ref readonly var row = ref rows[i];

                if (row.PhysicalAddressLength != 6)
                {
                    continue;
                }

                if (row.State is NL_NEIGHBOR_STATE.NlnsUnreachable or NL_NEIGHBOR_STATE.NlnsIncomplete)
                {
                    continue;
                }

                var macBytes = row.PhysicalAddress.AsReadOnlySpan().Slice(0, 6);
                var mac = new MacAddress(macBytes);
                if (!mac.IsValidUnicastDeviceMac)
                {
                    continue;
                }

                IPAddress? ip = ExtractIpAddress(in row.Address);
                if (ip != null)
                {
                    map[NormalizeIp(ip)] = mac;
                }
            }
        }
        finally
        {
            if (table != null)
            {
                PInvoke.FreeMibTable(table);
            }
        }

        return map;
    }

    private static IPAddress? ExtractIpAddress(in SOCKADDR_INET addr)
    {
        if (addr.si_family == ADDRESS_FAMILY.AF_INET)
        {
            uint ipv4Raw = addr.Ipv4.sin_addr.S_un.S_addr;
            Span<byte> bytes = stackalloc byte[4];
            BitConverter.TryWriteBytes(bytes, ipv4Raw);
            return new IPAddress(bytes);
        }

        if (addr.si_family == ADDRESS_FAMILY.AF_INET6)
        {
            return new IPAddress(addr.Ipv6.sin6_addr.u.Byte.AsReadOnlySpan());
        }

        return null;
    }

    private static unsafe bool TrySendArp(IPAddress ipv4, out MacAddress mac)
    {
        mac = default;
        if (ipv4.AddressFamily != AddressFamily.InterNetwork)
        {
            return false;
        }

        var addrBytes = ipv4.GetAddressBytes();
        uint destIp = BitConverter.ToUInt32(addrBytes, 0);
        uint macLen = 6;
        Span<byte> macBytes = stackalloc byte[6];

        fixed (byte* pMac = macBytes)
        {
            uint result = PInvoke.SendARP(destIp, 0, pMac, &macLen);
            if (result != 0 || macLen != 6)
            {
                return false;
            }
        }

        mac = new MacAddress(macBytes);
        return mac.IsValidUnicastDeviceMac;
    }
}
