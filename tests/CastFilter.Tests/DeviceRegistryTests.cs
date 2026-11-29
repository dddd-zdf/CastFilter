using System.Collections.Generic;
using System.Net;
using CastFilter.Discovery;
using CastFilter.Models;
using CastFilter.Network;

namespace CastFilter.Tests;

public sealed class DeviceRegistryTests
{
    [Fact]
    public void Ingest_MergesMultipleProtocolsWithSameMacIntoOneDevice()
    {
        var registry = new DeviceRegistry(new MacResolver());
        var tvMac = MacAddress.Parse("3C:5A:B4:11:22:33");
        var local = new HashSet<MacAddress> { MacAddress.Parse("10:20:30:40:50:60") };
        var gateway = new HashSet<MacAddress> { MacAddress.Parse("AA:00:00:00:00:01") };

        registry.IngestForTesting(
            new DeviceAnnouncement(
                CastProtocol.Dial,
                "uuid:dial-1",
                "192.168.1.88",
                "OLED55",
                "LG",
                [IPAddress.Parse("192.168.1.88")]),
            tvMac,
            local,
            gateway);

        registry.IngestForTesting(
            new DeviceAnnouncement(
                CastProtocol.GoogleCast,
                "cast-1",
                "Landlord Living Room TV",
                "Chromecast Built-In",
                "Google / Cast",
                [IPAddress.Parse("192.168.1.88")]),
            tvMac,
            local,
            gateway);

        registry.IngestForTesting(
            new DeviceAnnouncement(
                CastProtocol.SpotifyConnect,
                "spotify-1",
                "LG TV Spotify",
                null,
                "Spotify Connect",
                [IPAddress.Parse("192.168.1.88")]),
            tvMac,
            local,
            gateway);

        var snapshot = registry.GetSnapshot();
        var device = Assert.Single(snapshot);
        Assert.Equal(tvMac, device.Mac);
        Assert.Equal("Landlord Living Room TV", device.Name);
        Assert.Equal("OLED55", device.Model);
        Assert.Contains(CastProtocol.Dial, device.Protocols);
        Assert.Contains(CastProtocol.GoogleCast, device.Protocols);
        Assert.Contains(CastProtocol.SpotifyConnect, device.Protocols);
        Assert.False(device.IsRoutedBehindGateway);
        Assert.False(device.IsLocalHost);
    }

    [Fact]
    public void Ingest_FlagsDevicesWhoseMacIsDefaultGateway()
    {
        var registry = new DeviceRegistry(new MacResolver());
        var routerMac = MacAddress.Parse("AA:00:00:00:00:01");
        var local = new HashSet<MacAddress>();
        var gateway = new HashSet<MacAddress> { routerMac };

        var device = registry.IngestForTesting(
            new DeviceAnnouncement(
                CastProtocol.GoogleCast,
                "iot-tv",
                "IoT VLAN TV",
                null,
                null,
                [IPAddress.Parse("192.168.50.22")]),
            routerMac,
            local,
            gateway);

        Assert.True(device.IsRoutedBehindGateway);
    }

    [Fact]
    public void Ingest_ReplacesUuidNameWithFriendlyNameFromDial()
    {
        var registry = new DeviceRegistry(new MacResolver());
        var tvMac = MacAddress.Parse("08:9B:27:1D:BD:C5");
        var local = new HashSet<MacAddress>();
        var gateway = new HashSet<MacAddress>();

        registry.IngestForTesting(
            new DeviceAnnouncement(
                CastProtocol.SpotifyConnect,
                "76bcd95c-66ce-5b7e-aedd-5ae7b61ccb76",
                "76bcd95c-66ce-5b7e-aedd-5ae7b61ccb76",
                "KF22X",
                null,
                [IPAddress.Parse("192.168.1.77")]),
            tvMac,
            local,
            gateway);

        var merged = registry.IngestForTesting(
            new DeviceAnnouncement(
                CastProtocol.Dial,
                "uuid:76bcd95c-66ce-5b7e-aedd-5ae7b61ccb76",
                "43\" Philips Roku TV",
                "KF22X",
                "Philips",
                [IPAddress.Parse("192.168.1.77")]),
            tvMac,
            local,
            gateway);

        Assert.Equal("43\" Philips Roku TV", merged.Name);
        Assert.Equal("Philips", merged.Manufacturer);
    }
}
