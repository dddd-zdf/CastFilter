using System;
using System.Collections.Generic;
using System.IO;
using System.Net;
using System.Xml;
using System.Xml.Linq;

namespace CastFilter.Discovery;

public sealed record SsdpAnnouncement(
    string Location,
    string Usn,
    string TargetType,
    string? Server);

public sealed record SsdpDeviceMetadata(
    string FriendlyName,
    string? Manufacturer,
    string? ModelName,
    string? Udn);

/// <summary>
/// Pure SSDP header and UPnP/DIAL XML descriptor parser with XXE disabled.
/// </summary>
public static class SsdpParser
{
    public static SsdpAnnouncement? ParseHeaders(string rawMessage)
    {
        if (string.IsNullOrWhiteSpace(rawMessage))
        {
            return null;
        }

        var lines = rawMessage.Split(["\r\n", "\n"], StringSplitOptions.RemoveEmptyEntries);
        if (lines.Length == 0)
        {
            return null;
        }

        var headers = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        for (int i = 1; i < lines.Length; i++)
        {
            int colon = lines[i].IndexOf(':');
            if (colon <= 0)
            {
                continue;
            }

            string key = lines[i][..colon].Trim();
            string val = lines[i][(colon + 1)..].Trim();
            headers[key] = val;
        }

        if (!headers.TryGetValue("LOCATION", out var location) || string.IsNullOrWhiteSpace(location))
        {
            return null;
        }

        headers.TryGetValue("USN", out var usn);
        headers.TryGetValue("ST", out var st);
        if (string.IsNullOrWhiteSpace(st))
        {
            headers.TryGetValue("NT", out st);
        }

        headers.TryGetValue("SERVER", out var server);

        if (string.IsNullOrWhiteSpace(st))
        {
            return null;
        }

        return new SsdpAnnouncement(location, usn ?? string.Empty, st, server);
    }

    public static SsdpDeviceMetadata? ParseDeviceXml(string xml)
    {
        if (string.IsNullOrWhiteSpace(xml))
        {
            return null;
        }

        try
        {
            var settings = new XmlReaderSettings
            {
                DtdProcessing = DtdProcessing.Prohibit,
                XmlResolver = null
            };
            using var stringReader = new StringReader(xml);
            using var xmlReader = XmlReader.Create(stringReader, settings);
            var doc = XDocument.Load(xmlReader);

            XElement? deviceElement = null;
            foreach (var el in doc.Descendants())
            {
                if (string.Equals(el.Name.LocalName, "device", StringComparison.OrdinalIgnoreCase))
                {
                    deviceElement = el;
                    break;
                }
            }

            if (deviceElement == null)
            {
                return null;
            }

            string? friendlyName = GetChildValue(deviceElement, "friendlyName");
            if (string.IsNullOrWhiteSpace(friendlyName))
            {
                return null;
            }

            return new SsdpDeviceMetadata(
                friendlyName.Trim(),
                GetChildValue(deviceElement, "manufacturer")?.Trim(),
                GetChildValue(deviceElement, "modelName")?.Trim(),
                GetChildValue(deviceElement, "UDN")?.Trim());
        }
        catch (XmlException)
        {
            return null;
        }
    }

    public static bool TryValidateLocationUri(string location, out Uri uri)
    {
        uri = null!;
        if (!Uri.TryCreate(location, UriKind.Absolute, out var parsed))
        {
            return false;
        }

        if (!string.Equals(parsed.Scheme, Uri.UriSchemeHttp, StringComparison.OrdinalIgnoreCase))
        {
            return false;
        }

        if (!IPAddress.TryParse(parsed.Host, out var ip))
        {
            return false;
        }

        if (!LanIpGuard.IsPrivateOrLinkLocal(ip))
        {
            return false;
        }

        uri = parsed;
        return true;
    }

    private static string? GetChildValue(XElement parent, string localName)
    {
        foreach (var child in parent.Elements())
        {
            if (string.Equals(child.Name.LocalName, localName, StringComparison.OrdinalIgnoreCase))
            {
                return child.Value;
            }
        }

        return null;
    }
}
