using System;
using System.Collections.Generic;
using CastFilter.Models;
using CastFilter.Network;

namespace CastFilter.Wfp;

/// <summary>
/// Validates and deduplicates a FilterPolicy into an exact list of MAC addresses to block in WFP.
/// </summary>
public static class WfpFilterPlanner
{
    public static IReadOnlyList<MacAddress> BuildPlan(
        FilterPolicy policy,
        IReadOnlySet<MacAddress> localMacs,
        IReadOnlySet<MacAddress> gatewayMacs)
    {
        ArgumentNullException.ThrowIfNull(policy);
        ArgumentNullException.ThrowIfNull(localMacs);
        ArgumentNullException.ThrowIfNull(gatewayMacs);

        var seen = new HashSet<MacAddress>();
        var result = new List<MacAddress>();

        foreach (var entry in policy.BlockedDevices)
        {
            if (!MacAddress.TryParse(entry.Mac, out var mac))
            {
                throw new InvalidOperationException($"Invalid MAC address in policy: '{entry.Mac}'.");
            }

            var validation = MacSafetyValidator.ValidateForBlocking(mac, localMacs, gatewayMacs);
            if (!validation.IsAllowed)
            {
                throw new InvalidOperationException($"Refusing to block {mac}: {validation.Reason}");
            }

            if (seen.Add(mac))
            {
                result.Add(mac);
            }
        }

        return result;
    }
}
