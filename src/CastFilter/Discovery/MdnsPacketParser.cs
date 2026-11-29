using System;
using System.Buffers.Binary;
using System.Collections.Generic;
using System.Net;
using System.Text;

namespace CastFilter.Discovery;

public sealed class MdnsMessage
{
    public List<MdnsRecord> Records { get; } = [];
}

public abstract record MdnsRecord(string Name);

public sealed record MdnsPtrRecord(string Name, string Target) : MdnsRecord(Name);
public sealed record MdnsSrvRecord(string Name, ushort Port, string Target) : MdnsRecord(Name);
public sealed record MdnsTxtRecord(string Name, IReadOnlyDictionary<string, string> Properties) : MdnsRecord(Name);
public sealed record MdnsAddressRecord(string Name, IPAddress Address) : MdnsRecord(Name);

/// <summary>
/// Pure RFC 1035 / RFC 6762 mDNS packet builder and bounded parser.
/// </summary>
public static class MdnsPacketParser
{
    private const ushort TypeA = 1;
    private const ushort TypePtr = 12;
    private const ushort TypeTxt = 16;
    private const ushort TypeAaaa = 28;
    private const ushort TypeSrv = 33;

    public static byte[] BuildPtrQuery(string serviceType)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(serviceType);

        var bytes = new List<byte>(64);
        // Header: ID=0, Flags=0, QDCOUNT=1, ANCOUNT=0, NSCOUNT=0, ARCOUNT=0
        bytes.AddRange(new byte[] { 0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0 });

        var labels = serviceType.TrimEnd('.').Split('.', StringSplitOptions.RemoveEmptyEntries);
        foreach (var label in labels)
        {
            byte[] utf8 = Encoding.UTF8.GetBytes(label);
            if (utf8.Length > 63)
            {
                throw new ArgumentException($"DNS label exceeds 63 bytes: '{label}'.", nameof(serviceType));
            }
            bytes.Add((byte)utf8.Length);
            bytes.AddRange(utf8);
        }
        bytes.Add(0); // Root terminator

        // QTYPE = PTR (12), QCLASS = IN (1)
        bytes.Add(0);
        bytes.Add((byte)TypePtr);
        bytes.Add(0);
        bytes.Add(1);

        return [.. bytes];
    }

    public static MdnsMessage Parse(ReadOnlySpan<byte> packet)
    {
        var message = new MdnsMessage();
        if (packet.Length < 12)
        {
            return message;
        }

        ushort qdCount = BinaryPrimitives.ReadUInt16BigEndian(packet.Slice(4, 2));
        ushort anCount = BinaryPrimitives.ReadUInt16BigEndian(packet.Slice(6, 2));
        ushort nsCount = BinaryPrimitives.ReadUInt16BigEndian(packet.Slice(8, 2));
        ushort arCount = BinaryPrimitives.ReadUInt16BigEndian(packet.Slice(10, 2));

        int offset = 12;

        // Skip questions
        for (int i = 0; i < qdCount; i++)
        {
            if (!TryReadDomainName(packet, ref offset, out _))
            {
                return message;
            }
            if (offset + 4 > packet.Length)
            {
                return message;
            }
            offset += 4;
        }

        int totalRecords = anCount + nsCount + arCount;
        for (int i = 0; i < totalRecords; i++)
        {
            if (!TryReadDomainName(packet, ref offset, out string name))
            {
                break;
            }

            if (offset + 10 > packet.Length)
            {
                break;
            }

            ushort type = BinaryPrimitives.ReadUInt16BigEndian(packet.Slice(offset, 2));
            // class (2), ttl (4)
            ushort rdLength = BinaryPrimitives.ReadUInt16BigEndian(packet.Slice(offset + 8, 2));
            offset += 10;

            if (offset + rdLength > packet.Length)
            {
                break;
            }

            int rdataStart = offset;
            int rdataEnd = offset + rdLength;

            switch (type)
            {
                case TypePtr:
                {
                    int ptrOffset = rdataStart;
                    if (TryReadDomainName(packet, ref ptrOffset, out string target))
                    {
                        message.Records.Add(new MdnsPtrRecord(name, target));
                    }
                    break;
                }
                case TypeSrv when rdLength >= 6:
                {
                    ushort port = BinaryPrimitives.ReadUInt16BigEndian(packet.Slice(rdataStart + 4, 2));
                    int targetOffset = rdataStart + 6;
                    if (TryReadDomainName(packet, ref targetOffset, out string target))
                    {
                        message.Records.Add(new MdnsSrvRecord(name, port, target));
                    }
                    break;
                }
                case TypeTxt:
                {
                    var props = ParseTxtRecords(packet.Slice(rdataStart, rdLength));
                    message.Records.Add(new MdnsTxtRecord(name, props));
                    break;
                }
                case TypeA when rdLength == 4:
                {
                    var ip = new IPAddress(packet.Slice(rdataStart, 4));
                    message.Records.Add(new MdnsAddressRecord(name, ip));
                    break;
                }
                case TypeAaaa when rdLength == 16:
                {
                    var ip = new IPAddress(packet.Slice(rdataStart, 16));
                    message.Records.Add(new MdnsAddressRecord(name, ip));
                    break;
                }
            }

            offset = rdataEnd;
        }

        return message;
    }

    private static Dictionary<string, string> ParseTxtRecords(ReadOnlySpan<byte> rdata)
    {
        var props = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        int idx = 0;

        while (idx < rdata.Length)
        {
            byte len = rdata[idx++];
            if (len == 0 || idx + len > rdata.Length)
            {
                break;
            }

            string entry = Encoding.UTF8.GetString(rdata.Slice(idx, len));
            idx += len;

            int eq = entry.IndexOf('=');
            if (eq > 0)
            {
                string key = entry[..eq];
                string val = entry[(eq + 1)..];
                props[key] = val;
            }
            else if (entry.Length > 0)
            {
                props[entry] = string.Empty;
            }
        }

        return props;
    }

    public static bool TryReadDomainName(ReadOnlySpan<byte> packet, ref int offset, out string name)
    {
        var sb = new StringBuilder(64);
        int pos = offset;
        int endOffsetAfterName = -1;
        int hops = 0;

        while (pos < packet.Length)
        {
            byte len = packet[pos];

            if (len == 0)
            {
                if (endOffsetAfterName < 0)
                {
                    endOffsetAfterName = pos + 1;
                }
                offset = endOffsetAfterName;
                name = sb.ToString();
                return true;
            }

            if ((len & 0xC0) == 0xC0)
            {
                if (pos + 1 >= packet.Length)
                {
                    name = string.Empty;
                    return false;
                }

                if (++hops > 16)
                {
                    name = string.Empty;
                    return false;
                }

                int pointer = ((len & 0x3F) << 8) | packet[pos + 1];
                if (pointer >= packet.Length)
                {
                    name = string.Empty;
                    return false;
                }

                if (endOffsetAfterName < 0)
                {
                    endOffsetAfterName = pos + 2;
                }

                pos = pointer;
                continue;
            }

            if ((len & 0xC0) != 0)
            {
                name = string.Empty;
                return false;
            }

            pos++;
            if (pos + len > packet.Length)
            {
                name = string.Empty;
                return false;
            }

            if (sb.Length > 0)
            {
                sb.Append('.');
            }

            sb.Append(Encoding.UTF8.GetString(packet.Slice(pos, len)));
            pos += len;
        }

        name = string.Empty;
        return false;
    }
}
