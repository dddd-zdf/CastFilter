using System;
using System.Collections.Generic;
using CastFilter.Models;

namespace CastFilter.Network;

public readonly record struct MacValidationResult(bool IsAllowed, string? Reason)
{
    public static MacValidationResult Allowed() => new(true, null);
    public static MacValidationResult Blocked(string reason) => new(false, reason);
}

/// <summary>
/// Pure safety rules ensuring CastFilter never blocks invalid, multicast, local NIC, or router/gateway MACs.
/// </summary>
public static class MacSafetyValidator
{
    public static MacValidationResult ValidateForBlocking(
        MacAddress mac,
        IReadOnlySet<MacAddress> localMacs,
        IReadOnlySet<MacAddress> gatewayMacs)
    {
        ArgumentNullException.ThrowIfNull(localMacs);
        ArgumentNullException.ThrowIfNull(gatewayMacs);

        if (mac.IsZero)
        {
            return MacValidationResult.Blocked("Cannot block an all-zero MAC address.");
        }

        if (mac.IsBroadcast)
        {
            return MacValidationResult.Blocked("Cannot block the broadcast MAC address (FF:FF:FF:FF:FF:FF).");
        }

        if (mac.IsMulticast)
        {
            return MacValidationResult.Blocked("Cannot block a multicast MAC address.");
        }

        if (localMacs.Contains(mac))
        {
            return MacValidationResult.Blocked("Cannot block one of this PC's own network adapter MAC addresses.");
        }

        if (gatewayMacs.Contains(mac))
        {
            return MacValidationResult.Blocked(
                "This MAC belongs to your router / default gateway (device is on another subnet/VLAN). Blocking it would cut off your internet.");
        }

        return MacValidationResult.Allowed();
    }
}
