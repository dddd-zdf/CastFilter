using System.Net;
using CastFilter.Discovery;

namespace CastFilter.Tests;

public sealed class SsdpParserTests
{
    [Fact]
    public void ParseHeaders_ExtractsLocationUsnAndTarget()
    {
        const string raw =
            "HTTP/1.1 200 OK\r\n" +
            "CACHE-CONTROL: max-age=1800\r\n" +
            "LOCATION: http://192.168.1.45:8060/\r\n" +
            "ST: urn:dial-multiscreen-org:service:dial:1\r\n" +
            "USN: uuid:1234-5678::urn:dial-multiscreen-org:service:dial:1\r\n\r\n";

        var parsed = SsdpParser.ParseHeaders(raw);

        Assert.NotNull(parsed);
        Assert.Equal("http://192.168.1.45:8060/", parsed.Location);
        Assert.Equal("urn:dial-multiscreen-org:service:dial:1", parsed.TargetType);
        Assert.Contains("uuid:1234-5678", parsed.Usn);
    }

    [Fact]
    public void ParseDeviceXml_ExtractsUpnpFieldsAndRejectsDtd()
    {
        const string xml = """
            <?xml version="1.0"?>
            <root xmlns="urn:schemas-upnp-org:device-1-0">
              <device>
                <friendlyName>Upstairs Roku TV</friendlyName>
                <manufacturer>TCL</manufacturer>
                <modelName>55S455</modelName>
                <UDN>uuid:9999-aaaa</UDN>
              </device>
            </root>
            """;

        var meta = SsdpParser.ParseDeviceXml(xml);
        Assert.NotNull(meta);
        Assert.Equal("Upstairs Roku TV", meta.FriendlyName);
        Assert.Equal("TCL", meta.Manufacturer);
        Assert.Equal("55S455", meta.ModelName);
        Assert.Equal("uuid:9999-aaaa", meta.Udn);

        const string xxeXml = """
            <?xml version="1.0"?>
            <!DOCTYPE foo [ <!ENTITY xxe SYSTEM "file:///c:/windows/win.ini"> ]>
            <root><device><friendlyName>&xxe;</friendlyName></device></root>
            """;

        Assert.Null(SsdpParser.ParseDeviceXml(xxeXml));
    }

    [Theory]
    [InlineData("http://192.168.1.45:8060/dial.xml", true)]
    [InlineData("http://10.0.0.12:8008/ssdp/device-desc.xml", true)]
    [InlineData("http://172.16.4.20:1400/xml/device_description.xml", true)]
    [InlineData("http://127.0.0.1:8080/desc.xml", false)]
    [InlineData("http://8.8.8.8:80/desc.xml", false)]
    [InlineData("https://192.168.1.45:8060/desc.xml", false)]
    [InlineData("http://evil.example.com/desc.xml", false)]
    public void TryValidateLocationUri_EnforcesLanHttpOnly(string url, bool expected)
    {
        Assert.Equal(expected, SsdpParser.TryValidateLocationUri(url, out _));
    }

    [Theory]
    [InlineData("192.168.0.10", true)]
    [InlineData("10.1.2.3", true)]
    [InlineData("172.31.255.1", true)]
    [InlineData("169.254.1.5", true)]
    [InlineData("fe80::1", true)]
    [InlineData("127.0.0.1", false)]
    [InlineData("::1", false)]
    [InlineData("172.32.0.1", false)]
    [InlineData("1.1.1.1", false)]
    public void LanIpGuard_DistinguishesLanVsPublicOrLoopback(string ipStr, bool expected)
    {
        Assert.Equal(expected, LanIpGuard.IsPrivateOrLinkLocal(IPAddress.Parse(ipStr)));
    }
}
