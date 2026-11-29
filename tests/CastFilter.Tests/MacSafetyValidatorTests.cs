using System.Collections.Generic;
using CastFilter.Models;
using CastFilter.Network;

namespace CastFilter.Tests;

public sealed class MacSafetyValidatorTests
{
    private static readonly HashSet<MacAddress> LocalMacs = [MacAddress.Parse("10:20:30:40:50:60")];
    private static readonly HashSet<MacAddress> GatewayMacs = [MacAddress.Parse("AA:00:00:00:00:01")];

    [Fact]
    public void ValidateForBlocking_AllowsNormalLanDeviceMac()
    {
        var tvMac = MacAddress.Parse("3C:5A:B4:11:22:33");
        var result = MacSafetyValidator.ValidateForBlocking(tvMac, LocalMacs, GatewayMacs);

        Assert.True(result.IsAllowed);
        Assert.Null(result.Reason);
    }

    [Theory]
    [InlineData("00:00:00:00:00:00")]
    [InlineData("FF:FF:FF:FF:FF:FF")]
    [InlineData("01:00:5E:00:00:FB")]
    [InlineData("10:20:30:40:50:60")]
    [InlineData("AA:00:00:00:00:01")]
    public void ValidateForBlocking_RejectsUnsafeMacs(string macString)
    {
        var mac = MacAddress.Parse(macString);
        var result = MacSafetyValidator.ValidateForBlocking(mac, LocalMacs, GatewayMacs);

        Assert.False(result.IsAllowed);
        Assert.False(string.IsNullOrWhiteSpace(result.Reason));
    }
}
