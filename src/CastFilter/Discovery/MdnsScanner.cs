using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using CastFilter.Models;

namespace CastFilter.Discovery;

public sealed record DeviceAnnouncement(
    CastProtocol Protocol,
    string InstanceId,
    string Name,
    string? Model,
    string? Manufacturer,
    IReadOnlyList<IPAddress> IpAddresses,
    MacAddress? HintMac = null);

/// <summary>
/// Passive + active mDNS-SD scanner for Google Cast, Spotify Connect (LAN), AirPlay, and RAOP.
/// </summary>
public sealed class MdnsScanner : IDisposable
{
    private const string GoogleCastService = "_googlecast._tcp.local";
    private const string SpotifyConnectService = "_spotify-connect._tcp.local";
    private const string AirPlayService = "_airplay._tcp.local";
    private const string RaopService = "_raop._tcp.local";

    private static readonly string[] TargetServices =
    [
        GoogleCastService,
        SpotifyConnectService,
        AirPlayService,
        RaopService
    ];

    private static readonly IPAddress MulticastIp = IPAddress.Parse("224.0.0.251");
    private const int MdnsPort = 5353;

    private readonly Action<DeviceAnnouncement> _onAnnouncement;
    private readonly HttpClient _httpClient = new() { Timeout = TimeSpan.FromMilliseconds(1500) };
    private readonly List<UdpClient> _listeners = [];
    private readonly ConcurrentDictionary<string, InstanceState> _instances = new(StringComparer.OrdinalIgnoreCase);
    private readonly ConcurrentDictionary<string, HashSet<IPAddress>> _hosts = new(StringComparer.OrdinalIgnoreCase);
    private readonly ConcurrentDictionary<string, byte> _spotifyQueried = new(StringComparer.OrdinalIgnoreCase);
    private readonly object _sync = new();

    private CancellationTokenSource? _cts;

    private sealed class InstanceState
    {
        public required CastProtocol Protocol { get; init; }
        public required string InstanceName { get; init; }
        public string? TargetHost { get; set; }
        public ushort Port { get; set; }
        public Dictionary<string, string> Txt { get; } = new(StringComparer.OrdinalIgnoreCase);
    }

    public MdnsScanner(Action<DeviceAnnouncement> onAnnouncement)
    {
        _onAnnouncement = onAnnouncement ?? throw new ArgumentNullException(nameof(onAnnouncement));
    }

    public void Start()
    {
        lock (_sync)
        {
            if (_cts != null)
            {
                return;
            }

            _cts = new CancellationTokenSource();
            var token = _cts.Token;

            foreach (var nic in NetworkInterface.GetAllNetworkInterfaces())
            {
                if (nic.OperationalStatus != OperationalStatus.Up ||
                    nic.NetworkInterfaceType is NetworkInterfaceType.Loopback or NetworkInterfaceType.Tunnel)
                {
                    continue;
                }

                IPv4InterfaceProperties? ipv4Props;
                try
                {
                    ipv4Props = nic.GetIPProperties().GetIPv4Properties();
                }
                catch (NetworkInformationException)
                {
                    continue;
                }

                if (ipv4Props == null)
                {
                    continue;
                }

                var ipv4Addr = nic.GetIPProperties().UnicastAddresses
                    .FirstOrDefault(u => u.Address.AddressFamily == AddressFamily.InterNetwork)?.Address;
                if (ipv4Addr == null)
                {
                    continue;
                }

                try
                {
                    var client = new UdpClient(AddressFamily.InterNetwork);
                    client.Client.SetSocketOption(SocketOptionLevel.Socket, SocketOptionName.ReuseAddress, true);
                    client.Client.Bind(new IPEndPoint(IPAddress.Any, MdnsPort));
                    client.JoinMulticastGroup(MulticastIp, ipv4Addr);
                    client.Client.SetSocketOption(
                        SocketOptionLevel.IP,
                        SocketOptionName.MulticastInterface,
                        IPAddress.HostToNetworkOrder(ipv4Props.Index));

                    _listeners.Add(client);
                    _ = Task.Run(() => ReceiveLoopAsync(client, token), token);
                }
                catch
                {
                    // Ignore interfaces that cannot bind/join mDNS.
                }
            }
        }

        _ = ScanNowAsync();
    }

    public async Task ScanNowAsync()
    {
        List<UdpClient> clients;
        lock (_sync)
        {
            clients = [.. _listeners];
        }

        foreach (var service in TargetServices)
        {
            byte[] query = MdnsPacketParser.BuildPtrQuery(service);
            var endpoint = new IPEndPoint(MulticastIp, MdnsPort);

            foreach (var client in clients)
            {
                try
                {
                    await client.SendAsync(query, query.Length, endpoint).ConfigureAwait(false);
                }
                catch
                {
                    // Ignore transient interface send errors.
                }
            }
        }
    }

    private async Task ReceiveLoopAsync(UdpClient client, CancellationToken token)
    {
        while (!token.IsCancellationRequested)
        {
            try
            {
                var result = await client.ReceiveAsync(token).ConfigureAwait(false);
                ProcessPacket(result.Buffer, result.RemoteEndPoint.Address);
            }
            catch (OperationCanceledException)
            {
                break;
            }
            catch (ObjectDisposedException)
            {
                break;
            }
            catch
            {
                // Keep listening despite transient socket errors.
            }
        }
    }

    internal void ProcessPacket(ReadOnlySpan<byte> buffer, IPAddress senderIp)
    {
        var msg = MdnsPacketParser.Parse(buffer);
        if (msg.Records.Count == 0)
        {
            return;
        }

        var touchedInstances = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        foreach (var rec in msg.Records)
        {
            switch (rec)
            {
                case MdnsPtrRecord ptr:
                {
                    var protocol = MatchProtocol(ptr.Name);
                    if (protocol is { } p)
                    {
                        _instances.GetOrAdd(ptr.Target, key => new InstanceState
                        {
                            Protocol = p,
                            InstanceName = key
                        });
                        touchedInstances.Add(ptr.Target);
                    }
                    break;
                }
                case MdnsSrvRecord srv:
                {
                    if (_instances.TryGetValue(srv.Name, out var state))
                    {
                        state.Port = srv.Port;
                        state.TargetHost = srv.Target;
                        touchedInstances.Add(srv.Name);
                    }
                    else if (MatchProtocolFromInstance(srv.Name) is { } inferred)
                    {
                        var created = new InstanceState
                        {
                            Protocol = inferred,
                            InstanceName = srv.Name,
                            Port = srv.Port,
                            TargetHost = srv.Target
                        };
                        _instances.TryAdd(srv.Name, created);
                        touchedInstances.Add(srv.Name);
                    }
                    break;
                }
                case MdnsTxtRecord txt:
                {
                    if (!_instances.TryGetValue(txt.Name, out var state) &&
                        MatchProtocolFromInstance(txt.Name) is { } inferred)
                    {
                        state = new InstanceState
                        {
                            Protocol = inferred,
                            InstanceName = txt.Name
                        };
                        _instances.TryAdd(txt.Name, state);
                    }

                    if (state != null)
                    {
                        foreach (var kvp in txt.Properties)
                        {
                            state.Txt[kvp.Key] = kvp.Value;
                        }
                        touchedInstances.Add(txt.Name);
                    }
                    break;
                }
                case MdnsAddressRecord addr:
                {
                    var set = _hosts.GetOrAdd(addr.Name, _ => []);
                    lock (set)
                    {
                        set.Add(addr.Address);
                    }
                    break;
                }
            }
        }

        // Also re-check instances whose host just received an A/AAAA record in this packet
        foreach (var addr in msg.Records.OfType<MdnsAddressRecord>())
        {
            foreach (var kvp in _instances)
            {
                if (string.Equals(kvp.Value.TargetHost, addr.Name, StringComparison.OrdinalIgnoreCase))
                {
                    touchedInstances.Add(kvp.Key);
                }
            }
        }

        foreach (var instanceKey in touchedInstances)
        {
            if (!_instances.TryGetValue(instanceKey, out var state))
            {
                continue;
            }

            var ips = ResolveInstanceIps(state, senderIp);
            if (ips.Count == 0)
            {
                continue;
            }

            EmitAnnouncement(state, ips);

            if (state.Protocol == CastProtocol.SpotifyConnect && state.Port > 0)
            {
                var ipv4 = ips.FirstOrDefault(ip => ip.AddressFamily == AddressFamily.InterNetwork);
                if (ipv4 != null && LanIpGuard.IsPrivateOrLinkLocal(ipv4))
                {
                    _ = EnrichSpotifyDeviceAsync(state, ipv4, ips);
                }
            }
        }
    }

    private List<IPAddress> ResolveInstanceIps(InstanceState state, IPAddress senderIp)
    {
        var ips = new List<IPAddress>();
        if (!string.IsNullOrWhiteSpace(state.TargetHost) && _hosts.TryGetValue(state.TargetHost, out var hostSet))
        {
            lock (hostSet)
            {
                ips.AddRange(hostSet);
            }
        }

        if (ips.Count == 0 && LanIpGuard.IsPrivateOrLinkLocal(senderIp))
        {
            ips.Add(senderIp);
        }

        return ips;
    }

    private void EmitAnnouncement(InstanceState state, List<IPAddress> ips)
    {
        string rawName = ExtractFriendlyInstanceLabel(state.InstanceName);
        string name = rawName;
        string? model = null;
        string? manufacturer = null;
        MacAddress? hintMac = null;

        switch (state.Protocol)
        {
            case CastProtocol.GoogleCast:
                if (state.Txt.TryGetValue("fn", out var fn) && !string.IsNullOrWhiteSpace(fn))
                {
                    name = fn.Trim();
                }
                if (state.Txt.TryGetValue("md", out var md) && !string.IsNullOrWhiteSpace(md))
                {
                    model = md.Trim();
                }
                break;

            case CastProtocol.SpotifyConnect:
                break;

            case CastProtocol.AirPlay:
                if (state.Txt.TryGetValue("model", out var apModel) && !string.IsNullOrWhiteSpace(apModel))
                {
                    model = apModel.Trim();
                }
                if (state.Txt.TryGetValue("manufacturer", out var apMan) && !string.IsNullOrWhiteSpace(apMan))
                {
                    manufacturer = apMan.Trim();
                }
                if (state.Txt.TryGetValue("deviceid", out var devId) && MacAddress.TryParse(devId, out var parsedMac) &&
                    parsedMac.IsValidUnicastDeviceMac)
                {
                    hintMac = parsedMac;
                }
                // Strip leading MAC@ prefix on RAOP names (e.g. "001122334455@Bedroom Speaker")
                int at = name.IndexOf('@');
                if (at > 0 && at < name.Length - 1)
                {
                    name = name[(at + 1)..];
                }
                break;
        }

        _onAnnouncement(new DeviceAnnouncement(
            state.Protocol,
            state.InstanceName,
            name,
            model,
            manufacturer,
            ips,
            hintMac));
    }

    private async Task EnrichSpotifyDeviceAsync(InstanceState state, IPAddress ipv4, List<IPAddress> ips)
    {
        string key = $"{ipv4}:{state.Port}";
        if (!_spotifyQueried.TryAdd(key, 0))
        {
            return;
        }

        string cpath = state.Txt.TryGetValue("CPath", out var rawPath) && !string.IsNullOrWhiteSpace(rawPath)
            ? rawPath.TrimStart('/')
            : "zc";

        string url = $"http://{ipv4}:{state.Port}/{cpath}?action=getInfo";
        try
        {
            using var resp = await _httpClient.GetAsync(url).ConfigureAwait(false);
            if (!resp.IsSuccessStatusCode)
            {
                return;
            }

            string json = await resp.Content.ReadAsStringAsync().ConfigureAwait(false);
            using var doc = JsonDocument.Parse(json);
            var root = doc.RootElement;

            string? remoteName = root.TryGetProperty("remoteName", out var rn) ? rn.GetString() : null;
            string? brand = root.TryGetProperty("brandDisplayName", out var bd) ? bd.GetString() : null;
            string? model = root.TryGetProperty("modelDisplayName", out var md) ? md.GetString() : null;

            if (!string.IsNullOrWhiteSpace(remoteName))
            {
                _onAnnouncement(new DeviceAnnouncement(
                    CastProtocol.SpotifyConnect,
                    state.InstanceName,
                    remoteName.Trim(),
                    model?.Trim(),
                    string.IsNullOrWhiteSpace(brand) ? null : brand.Trim(),
                    ips));
            }
        }
        catch
        {
            // Device may not expose HTTP getInfo or timed out; keep instance-name announcement.
        }
    }

    private static string ExtractFriendlyInstanceLabel(string fullname)
    {
        foreach (var svc in TargetServices)
        {
            string suffix = "." + svc;
            if (fullname.EndsWith(suffix, StringComparison.OrdinalIgnoreCase))
            {
                return fullname[..^suffix.Length];
            }
        }
        int dot = fullname.IndexOf('.');
        return dot > 0 ? fullname[..dot] : fullname;
    }

    private static CastProtocol? MatchProtocol(string serviceType)
    {
        string normalized = serviceType.TrimEnd('.');
        if (normalized.Equals(GoogleCastService, StringComparison.OrdinalIgnoreCase)) return CastProtocol.GoogleCast;
        if (normalized.Equals(SpotifyConnectService, StringComparison.OrdinalIgnoreCase)) return CastProtocol.SpotifyConnect;
        if (normalized.Equals(AirPlayService, StringComparison.OrdinalIgnoreCase)) return CastProtocol.AirPlay;
        if (normalized.Equals(RaopService, StringComparison.OrdinalIgnoreCase)) return CastProtocol.AirPlay;
        return null;
    }

    private static CastProtocol? MatchProtocolFromInstance(string instanceFullname)
    {
        string normalized = instanceFullname.TrimEnd('.');
        if (normalized.EndsWith("." + GoogleCastService, StringComparison.OrdinalIgnoreCase)) return CastProtocol.GoogleCast;
        if (normalized.EndsWith("." + SpotifyConnectService, StringComparison.OrdinalIgnoreCase)) return CastProtocol.SpotifyConnect;
        if (normalized.EndsWith("." + AirPlayService, StringComparison.OrdinalIgnoreCase)) return CastProtocol.AirPlay;
        if (normalized.EndsWith("." + RaopService, StringComparison.OrdinalIgnoreCase)) return CastProtocol.AirPlay;
        return null;
    }

    public void Dispose()
    {
        lock (_sync)
        {
            _cts?.Cancel();
            _cts?.Dispose();
            _cts = null;

            foreach (var client in _listeners)
            {
                client.Dispose();
            }
            _listeners.Clear();
        }
        _httpClient.Dispose();
    }
}
