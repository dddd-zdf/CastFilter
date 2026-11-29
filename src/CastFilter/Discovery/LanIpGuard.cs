using System.Net;
using System.Net.Sockets;

namespace CastFilter.Discovery;

/// <summary>
/// Ensures local HTTP metadata fetches only target private/link-local LAN addresses (prevents SSRF).
/// </summary>
public static class LanIpGuard
{
    public static bool IsPrivateOrLinkLocal(IPAddress ip)
    {
        if (ip.IsIPv4MappedToIPv6)
        {
            ip = ip.MapToIPv4();
        }

        if (IPAddress.IsLoopback(ip))
        {
            return false;
        }

        if (ip.AddressFamily == AddressFamily.InterNetwork)
        {
            byte[] b = ip.GetAddressBytes();
            if (b[0] == 10) return true; // 10.0.0.0/8
            if (b[0] == 172 && b[1] >= 16 && b[1] <= 31) return true; // 172.16.0.0/12
            if (b[0] == 192 && b[1] == 168) return true; // 192.168.0.0/16
            if (b[0] == 169 && b[1] == 254) return true; // 169.254.0.0/16 link-local
            return false;
        }

        if (ip.AddressFamily == AddressFamily.InterNetworkV6)
        {
            if (ip.IsIPv6LinkLocal) return true; // fe80::/10
            byte[] b = ip.GetAddressBytes();
            // Unique Local Address fc00::/7
            if ((b[0] & 0xFE) == 0xFC) return true;
            return false;
        }

        return false;
    }
}
