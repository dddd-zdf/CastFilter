using System;
using System.Collections.Generic;
using CastFilter.Models;
using CastFilter.Wfp;

namespace CastFilter.Tests;

public sealed class WfpFilterPlannerTests
{
    private static readonly HashSet<MacAddress> LocalMacs = [MacAddress.Parse("10:20:30:40:50:60")];
    private static readonly HashSet<MacAddress> GatewayMacs = [MacAddress.Parse("AA:00:00:00:00:01")];

    [Fact]
    public void BuildPlan_DeduplicatesAndNormalizesMacs()
    {
        var policy = new FilterPolicy
        {
            BlockedDevices =
            [
                new BlockEntry { Mac = "3c:5a:b4:11:22:33", Label = "Living Room TV" },
                new BlockEntry { Mac = "3C-5A-B4-11-22-33", Label = "Living Room TV Duplicate" },
                new BlockEntry { Mac = "44:55:66:77:88:99", Label = "Bedroom Speaker" }
            ]
        };

        var plan = WfpFilterPlanner.BuildPlan(policy, LocalMacs, GatewayMacs);

        Assert.Equal(2, plan.Count);
        Assert.Equal(MacAddress.Parse("3C:5A:B4:11:22:33"), plan[0]);
        Assert.Equal(MacAddress.Parse("44:55:66:77:88:99"), plan[1]);
    }

    [Fact]
    public void BuildPlan_ThrowsIfPolicyContainsGatewayMac()
    {
        var policy = new FilterPolicy
        {
            BlockedDevices =
            [
                new BlockEntry { Mac = "AA:00:00:00:00:01", Label = "Router" }
            ]
        };

        Assert.Throws<InvalidOperationException>(() =>
            WfpFilterPlanner.BuildPlan(policy, LocalMacs, GatewayMacs));
    }
}
