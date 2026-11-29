using System.Text.Json;
using CastFilter.Models;

namespace CastFilter.Tests;

public sealed class MacAddressTests
{
    [Theory]
    [InlineData("aa:bb:cc:dd:ee:ff", "AA:BB:CC:DD:EE:FF")]
    [InlineData("AA-BB-CC-DD-EE-FF", "AA:BB:CC:DD:EE:FF")]
    [InlineData("aabbccddeeff", "AA:BB:CC:DD:EE:FF")]
    [InlineData(" 04:d9:f5:12:34:56 ", "04:D9:F5:12:34:56")]
    public void TryParse_AcceptsStandardFormatsAndFormatsCanonical(string input, string expected)
    {
        Assert.True(MacAddress.TryParse(input, out var mac));
        Assert.Equal(expected, mac.ToString());
    }

    [Theory]
    [InlineData("")]
    [InlineData("   ")]
    [InlineData("AA:BB:CC:DD:EE")]
    [InlineData("AA:BB:CC:DD:EE:FF:00")]
    [InlineData("ZZ:BB:CC:DD:EE:FF")]
    public void TryParse_RejectsMalformedInputs(string input)
    {
        Assert.False(MacAddress.TryParse(input, out _));
    }

    [Fact]
    public void SpecialMacProperties_AreDetectedAccurately()
    {
        var zero = MacAddress.Parse("00:00:00:00:00:00");
        var broadcast = MacAddress.Parse("FF:FF:FF:FF:FF:FF");
        var multicast = MacAddress.Parse("01:00:5E:00:00:FB");
        var unicast = MacAddress.Parse("3C:5A:B4:11:22:33");

        Assert.True(zero.IsZero);
        Assert.False(zero.IsValidUnicastDeviceMac);

        Assert.True(broadcast.IsBroadcast);
        Assert.True(broadcast.IsMulticast);
        Assert.False(broadcast.IsValidUnicastDeviceMac);

        Assert.True(multicast.IsMulticast);
        Assert.False(multicast.IsValidUnicastDeviceMac);

        Assert.True(unicast.IsValidUnicastDeviceMac);
    }

    [Fact]
    public void JsonRoundTrip_PreservesCanonicalMac()
    {
        var original = MacAddress.Parse("3c-5a-b4-11-22-33");
        string json = JsonSerializer.Serialize(original);
        Assert.Equal("\"3C:5A:B4:11:22:33\"", json);

        var deserialized = JsonSerializer.Deserialize<MacAddress>(json);
        Assert.Equal(original, deserialized);
    }
}
