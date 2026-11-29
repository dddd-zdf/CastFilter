using System;
using System.Collections.Generic;
using System.Linq;
using System.Net;
using System.Text;
using CastFilter.Discovery;

namespace CastFilter.Tests;

public sealed class MdnsPacketParserTests
{
    [Fact]
    public void BuildPtrQuery_ProducesValidDnsHeaderAndQname()
    {
        byte[] packet = MdnsPacketParser.BuildPtrQuery("_googlecast._tcp.local");

        Assert.True(packet.Length > 12);
        Assert.Equal(0, packet[4]);
        Assert.Equal(1, packet[5]); // QDCOUNT = 1
        Assert.Equal(11, packet[12]); // "_googlecast" length = 11
    }

    [Fact]
    public void Parse_DecodesPtrSrvTxtAndARecordsWithCompression()
    {
        var pkt = new List<byte>
        {
            // Header: ID=0, Flags=0x8400, QD=0, AN=4, NS=0, AR=0
            0x00, 0x00, 0x84, 0x00, 0x00, 0x00, 0x00, 0x04, 0x00, 0x00, 0x00, 0x00
        };

        // Record 1: PTR _googlecast._tcp.local -> Chromecast-123._googlecast._tcp.local
        int serviceNameOffset = pkt.Count;
        WriteDomainName(pkt, "_googlecast._tcp.local");
        WriteRecordHeader(pkt, 12, 1, 120);
        int rdataLenPos = pkt.Count;
        pkt.Add(0); pkt.Add(0); // placeholder rdlength
        int instanceOffset = pkt.Count;
        WriteLabel(pkt, "Chromecast-123");
        WritePointer(pkt, serviceNameOffset);
        PatchLength(pkt, rdataLenPos);

        // Record 2: SRV instance -> castbox.local:8009
        WritePointer(pkt, instanceOffset);
        WriteRecordHeader(pkt, 33, 1, 120);
        rdataLenPos = pkt.Count;
        pkt.Add(0); pkt.Add(0);
        pkt.AddRange(new byte[] { 0x00, 0x00, 0x00, 0x00, 0x1F, 0x49 }); // priority=0, weight=0, port=8009
        int hostOffset = pkt.Count;
        WriteDomainName(pkt, "castbox.local");
        PatchLength(pkt, rdataLenPos);

        // Record 3: TXT instance -> fn=Landlord TV, md=Chromecast Ultra
        WritePointer(pkt, instanceOffset);
        WriteRecordHeader(pkt, 16, 1, 120);
        rdataLenPos = pkt.Count;
        pkt.Add(0); pkt.Add(0);
        WriteTxtEntry(pkt, "fn=Landlord TV");
        WriteTxtEntry(pkt, "md=Chromecast Ultra");
        PatchLength(pkt, rdataLenPos);

        // Record 4: A castbox.local -> 192.168.1.77
        WritePointer(pkt, hostOffset);
        WriteRecordHeader(pkt, 1, 1, 120);
        pkt.Add(0); pkt.Add(4);
        pkt.AddRange(new byte[] { 192, 168, 1, 77 });

        var msg = MdnsPacketParser.Parse(pkt.ToArray());

        var ptr = Assert.Single(msg.Records.OfType<MdnsPtrRecord>());
        Assert.Equal("_googlecast._tcp.local", ptr.Name);
        Assert.Equal("Chromecast-123._googlecast._tcp.local", ptr.Target);

        var srv = Assert.Single(msg.Records.OfType<MdnsSrvRecord>());
        Assert.Equal((ushort)8009, srv.Port);
        Assert.Equal("castbox.local", srv.Target);

        var txt = Assert.Single(msg.Records.OfType<MdnsTxtRecord>());
        Assert.Equal("Landlord TV", txt.Properties["fn"]);
        Assert.Equal("Chromecast Ultra", txt.Properties["md"]);

        var addr = Assert.Single(msg.Records.OfType<MdnsAddressRecord>());
        Assert.Equal(IPAddress.Parse("192.168.1.77"), addr.Address);
    }

    [Fact]
    public void TryReadDomainName_StopsOnCompressionPointerLoop()
    {
        // Offset 0 points back to offset 0 (infinite loop if unguarded)
        byte[] malicious = [0xC0, 0x00];
        int offset = 0;

        bool ok = MdnsPacketParser.TryReadDomainName(malicious, ref offset, out _);

        Assert.False(ok);
    }

    private static void WriteDomainName(List<byte> buf, string name)
    {
        foreach (var label in name.Split('.'))
        {
            WriteLabel(buf, label);
        }
        buf.Add(0);
    }

    private static void WriteLabel(List<byte> buf, string label)
    {
        byte[] utf8 = Encoding.UTF8.GetBytes(label);
        buf.Add((byte)utf8.Length);
        buf.AddRange(utf8);
    }

    private static void WritePointer(List<byte> buf, int targetOffset)
    {
        buf.Add((byte)(0xC0 | ((targetOffset >> 8) & 0x3F)));
        buf.Add((byte)(targetOffset & 0xFF));
    }

    private static void WriteRecordHeader(List<byte> buf, ushort type, ushort cls, uint ttl)
    {
        buf.Add((byte)(type >> 8)); buf.Add((byte)(type & 0xFF));
        buf.Add((byte)(cls >> 8)); buf.Add((byte)(cls & 0xFF));
        buf.Add((byte)(ttl >> 24)); buf.Add((byte)((ttl >> 16) & 0xFF));
        buf.Add((byte)((ttl >> 8) & 0xFF)); buf.Add((byte)(ttl & 0xFF));
    }

    private static void WriteTxtEntry(List<byte> buf, string entry)
    {
        byte[] utf8 = Encoding.UTF8.GetBytes(entry);
        buf.Add((byte)utf8.Length);
        buf.AddRange(utf8);
    }

    private static void PatchLength(List<byte> buf, int lenPos)
    {
        int rdataLen = buf.Count - (lenPos + 2);
        buf[lenPos] = (byte)(rdataLen >> 8);
        buf[lenPos + 1] = (byte)(rdataLen & 0xFF);
    }
}
