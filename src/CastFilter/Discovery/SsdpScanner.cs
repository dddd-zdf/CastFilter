using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using CastFilter.Models;

namespace CastFilter.Discovery;

/// <summary>
/// Discovers Smart TVs, YouTube DIAL devices, Roku, and DLNA MediaRenderers via SSDP (UDP 239.255.255.250:1900).
/// </summary>
public sealed class SsdpScanner : IDisposable
{
    private static readonly IPAddress MulticastIp = IPAddress.Parse("239.255.255.250");
    private const int SsdpPort = 1900;

    private static readonly string[] SearchTargets =
    [
        "urn:dial-multiscreen-org:service:dial:1",
        "urn:schemas-upnp-org:device:MediaRenderer:1"
    ];

    private readonly Action<DeviceAnnouncement> _onAnnouncement;
    private readonly HttpClient _httpClient = new() { Timeout = TimeSpan.FromSeconds(2) };
    private readonly List<UdpClient> _searchSockets = [];
    private readonly ConcurrentDictionary<string, byte> _seenLocations = new(StringComparer.OrdinalIgnoreCase);
    private readonly object _sync = new();
    private UdpClient? _notifyListener;
    private CancellationTokenSource? _cts;

    public SsdpScanner(Action<DeviceAnnouncement> onAnnouncement)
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

                var ipv4 = nic.GetIPProperties().UnicastAddresses
                    .FirstOrDefault(u => u.Address.AddressFamily == AddressFamily.InterNetwork)?.Address;
                if (ipv4 == null)
                {
                    continue;
                }

                try
                {
                    var sock = new UdpClient(new IPEndPoint(ipv4, 0));
                    _searchSockets.Add(sock);
                    _ = Task.Run(() => ReceiveLoopAsync(sock, token), token);
                }
                catch
                {
                    // Ignore interface bind failure.
                }
            }

            try
            {
                _notifyListener = new UdpClient(AddressFamily.InterNetwork);
                _notifyListener.Client.SetSocketOption(SocketOptionLevel.Socket, SocketOptionName.ReuseAddress, true);
                _notifyListener.Client.Bind(new IPEndPoint(IPAddress.Any, SsdpPort));
                _notifyListener.JoinMulticastGroup(MulticastIp);
                _ = Task.Run(() => ReceiveLoopAsync(_notifyListener, token), token);
            }
            catch
            {
                _notifyListener?.Dispose();
                _notifyListener = null;
            }
        }

        _ = ScanNowAsync();
    }

    public async Task ScanNowAsync()
    {
        List<UdpClient> sockets;
        lock (_sync)
        {
            sockets = [.. _searchSockets];
        }

        var endpoint = new IPEndPoint(MulticastIp, SsdpPort);
        foreach (var st in SearchTargets)
        {
            string payload =
                "M-SEARCH * HTTP/1.1\r\n" +
                "HOST: 239.255.255.250:1900\r\n" +
                "MAN: \"ssdp:discover\"\r\n" +
                "MX: 2\r\n" +
                $"ST: {st}\r\n\r\n";

            byte[] bytes = Encoding.ASCII.GetBytes(payload);
            foreach (var sock in sockets)
            {
                try
                {
                    await sock.SendAsync(bytes, bytes.Length, endpoint).ConfigureAwait(false);
                }
                catch
                {
                    // Ignore transient send failure.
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
                string text = Encoding.UTF8.GetString(result.Buffer);
                var announcement = SsdpParser.ParseHeaders(text);
                if (announcement == null)
                {
                    continue;
                }

                CastProtocol? protocol = ClassifyTarget(announcement.TargetType);
                if (protocol == null)
                {
                    continue;
                }

                if (!SsdpParser.TryValidateLocationUri(announcement.Location, out var uri))
                {
                    continue;
                }

                string cacheKey = $"{protocol}:{uri}";
                if (!_seenLocations.TryAdd(cacheKey, 0))
                {
                    // Still refresh IP/last-seen using host IP.
                    if (IPAddress.TryParse(uri.Host, out var knownIp))
                    {
                        _onAnnouncement(new DeviceAnnouncement(
                            protocol.Value,
                            string.IsNullOrWhiteSpace(announcement.Usn) ? uri.ToString() : announcement.Usn,
                            uri.Host,
                            null,
                            null,
                            [knownIp]));
                    }
                    continue;
                }

                _ = FetchDescriptorAsync(protocol.Value, announcement, uri, token);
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
                // Ignore transient errors.
            }
        }
    }

    private async Task FetchDescriptorAsync(
        CastProtocol protocol,
        SsdpAnnouncement raw,
        Uri uri,
        CancellationToken token)
    {
        if (!IPAddress.TryParse(uri.Host, out var deviceIp))
        {
            return;
        }

        try
        {
            using var resp = await _httpClient.GetAsync(uri, HttpCompletionOption.ResponseHeadersRead, token).ConfigureAwait(false);
            if (!resp.IsSuccessStatusCode)
            {
                return;
            }

            if (resp.Content.Headers.ContentLength is > 131_072)
            {
                return;
            }

            string xml = await resp.Content.ReadAsStringAsync(token).ConfigureAwait(false);
            var metadata = SsdpParser.ParseDeviceXml(xml);
            if (metadata == null)
            {
                return;
            }

            string id = !string.IsNullOrWhiteSpace(metadata.Udn)
                ? metadata.Udn
                : !string.IsNullOrWhiteSpace(raw.Usn)
                    ? raw.Usn
                    : uri.ToString();

            _onAnnouncement(new DeviceAnnouncement(
                protocol,
                id,
                metadata.FriendlyName,
                metadata.ModelName,
                metadata.Manufacturer,
                [deviceIp]));
        }
        catch
        {
            // Descriptor fetch failed or timed out; ignore cleanly.
        }
    }

    private static CastProtocol? ClassifyTarget(string targetType)
    {
        if (targetType.Contains("dial-multiscreen-org", StringComparison.OrdinalIgnoreCase))
        {
            return CastProtocol.Dial;
        }

        if (targetType.Contains("MediaRenderer", StringComparison.OrdinalIgnoreCase))
        {
            return CastProtocol.Dlna;
        }

        return null;
    }

    public void Dispose()
    {
        lock (_sync)
        {
            _cts?.Cancel();
            _cts?.Dispose();
            _cts = null;

            foreach (var sock in _searchSockets)
            {
                sock.Dispose();
            }
            _searchSockets.Clear();

            _notifyListener?.Dispose();
            _notifyListener = null;
        }

        _httpClient.Dispose();
    }
}
