using System;
using System.Collections.Generic;
using System.Runtime.InteropServices;
using CastFilter.Models;
using CastFilter.Network;
using Windows.Win32;
using Windows.Win32.NetworkManagement.WindowsFilteringPlatform;
using Windows.Win32.Security;

namespace CastFilter.Wfp;

/// <summary>
/// Manages persistent Layer 2 MAC blocking rules in the Windows Filtering Platform (WFP).
/// </summary>
public sealed class WfpEngine
{
    public static readonly Guid ProviderKey = new("6E8E4A2D-1F6B-4C8B-A1D2-9C4B3E7D8F10");
    public static readonly Guid SublayerKey = new("A4D3E1C8-52B4-4F7A-9E6C-2B8F4D1E9A30");

    private const uint FwpEAlreadyExists = 0x80320009;
    private const uint FwpESublayerNotFound = 0x80320007;
    private const uint FwpEProviderNotFound = 0x80320005;

    public unsafe AppliedState Apply(FilterPolicy policy, NetworkGuardSnapshot guard)
    {
        ArgumentNullException.ThrowIfNull(policy);
        ArgumentNullException.ThrowIfNull(guard);

        var plannedMacs = WfpFilterPlanner.BuildPlan(policy, guard.LocalMacs, guard.GatewayMacs);

        FWPM_ENGINE_HANDLE engine = default;
        uint openErr = PInvoke.FwpmEngineOpen0(null, unchecked((uint)PInvoke.RPC_C_AUTHN_DEFAULT), null, null, &engine);
        ThrowIfWfpFailed(openErr, "FwpmEngineOpen0");

        try
        {
            uint txErr = PInvoke.FwpmTransactionBegin0(engine, 0);
            ThrowIfWfpFailed(txErr, "FwpmTransactionBegin0");
            bool committed = false;

            try
            {
                DeleteAllCastFilterRules(engine);

                if (plannedMacs.Count == 0)
                {
                    DeleteSublayerAndProviderIfPresent(engine);
                    uint commitEmptyErr = PInvoke.FwpmTransactionCommit0(engine);
                    ThrowIfWfpFailed(commitEmptyErr, "FwpmTransactionCommit0");
                    committed = true;

                    return new AppliedState
                    {
                        AppliedUtc = DateTimeOffset.UtcNow,
                        FilterCount = 0,
                        BlockedMacs = [],
                        ProviderActive = false
                    };
                }

                EnsureProviderAndSublayer(engine);

                int filterCount = 0;
                var blockedStrings = new List<string>(plannedMacs.Count);
                foreach (var mac in plannedMacs)
                {
                    AddMacBlockFilter(
                        engine,
                        PInvoke.FWPM_LAYER_INBOUND_MAC_FRAME_ETHERNET,
                        mac,
                        $"CastFilter Block Inbound {mac}",
                        $"Persistent inbound Layer 2 MAC block for {mac}");

                    AddMacBlockFilter(
                        engine,
                        PInvoke.FWPM_LAYER_OUTBOUND_MAC_FRAME_ETHERNET,
                        mac,
                        $"CastFilter Block Outbound {mac}",
                        $"Persistent outbound Layer 2 MAC block for {mac}");

                    filterCount += 2;
                    blockedStrings.Add(mac.ToString());
                }

                uint commitErr = PInvoke.FwpmTransactionCommit0(engine);
                ThrowIfWfpFailed(commitErr, "FwpmTransactionCommit0");
                committed = true;

                return new AppliedState
                {
                    AppliedUtc = DateTimeOffset.UtcNow,
                    FilterCount = filterCount,
                    BlockedMacs = blockedStrings,
                    ProviderActive = true
                };
            }
            finally
            {
                if (!committed)
                {
                    PInvoke.FwpmTransactionAbort0(engine);
                }
            }
        }
        finally
        {
            if (!engine.IsNull)
            {
                PInvoke.FwpmEngineClose0(engine);
            }
        }
    }

    public unsafe AppliedState Reset()
    {
        FWPM_ENGINE_HANDLE engine = default;
        uint openErr = PInvoke.FwpmEngineOpen0(null, unchecked((uint)PInvoke.RPC_C_AUTHN_DEFAULT), null, null, &engine);
        ThrowIfWfpFailed(openErr, "FwpmEngineOpen0");

        try
        {
            uint txErr = PInvoke.FwpmTransactionBegin0(engine, 0);
            ThrowIfWfpFailed(txErr, "FwpmTransactionBegin0");
            bool committed = false;

            try
            {
                DeleteAllCastFilterRules(engine);
                DeleteSublayerAndProviderIfPresent(engine);

                uint commitErr = PInvoke.FwpmTransactionCommit0(engine);
                ThrowIfWfpFailed(commitErr, "FwpmTransactionCommit0");
                committed = true;

                return new AppliedState
                {
                    AppliedUtc = DateTimeOffset.UtcNow,
                    FilterCount = 0,
                    BlockedMacs = [],
                    ProviderActive = false
                };
            }
            finally
            {
                if (!committed)
                {
                    PInvoke.FwpmTransactionAbort0(engine);
                }
            }
        }
        finally
        {
            if (!engine.IsNull)
            {
                PInvoke.FwpmEngineClose0(engine);
            }
        }
    }

    public unsafe AppliedState Verify()
    {
        FWPM_ENGINE_HANDLE engine = default;
        uint openErr = PInvoke.FwpmEngineOpen0(null, unchecked((uint)PInvoke.RPC_C_AUTHN_DEFAULT), null, null, &engine);
        ThrowIfWfpFailed(openErr, "FwpmEngineOpen0");

        try
        {
            var (filterIds, macs) = EnumerateCastFilterRules(engine);
            var distinctMacs = new SortedSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach (var mac in macs)
            {
                distinctMacs.Add(mac.ToString());
            }

            return new AppliedState
            {
                AppliedUtc = DateTimeOffset.UtcNow,
                FilterCount = filterIds.Count,
                BlockedMacs = [.. distinctMacs],
                ProviderActive = filterIds.Count > 0
            };
        }
        finally
        {
            if (!engine.IsNull)
            {
                PInvoke.FwpmEngineClose0(engine);
            }
        }
    }

    private static unsafe void EnsureProviderAndSublayer(FWPM_ENGINE_HANDLE engine)
    {
        Guid providerKey = ProviderKey;
        fixed (char* pProvName = "CastFilter")
        fixed (char* pProvDesc = "CastFilter persistent MAC-based cast device blocker")
        {
            var provider = new FWPM_PROVIDER0
            {
                providerKey = providerKey,
                flags = PInvoke.FWPM_PROVIDER_FLAG_PERSISTENT,
                displayData = new FWPM_DISPLAY_DATA0
                {
                    name = pProvName,
                    description = pProvDesc
                }
            };

            uint addProvErr = PInvoke.FwpmProviderAdd0(engine, &provider, default(PSECURITY_DESCRIPTOR));
            if (addProvErr != 0 && addProvErr != FwpEAlreadyExists)
            {
                ThrowIfWfpFailed(addProvErr, "FwpmProviderAdd0");
            }
        }

        Guid sublayerKey = SublayerKey;
        fixed (char* pSubName = "CastFilter Sublayer")
        fixed (char* pSubDesc = "CastFilter Layer 2 MAC blocking sublayer")
        {
            var sublayer = new FWPM_SUBLAYER0
            {
                subLayerKey = sublayerKey,
                providerKey = &providerKey,
                flags = PInvoke.FWPM_SUBLAYER_FLAG_PERSISTENT,
                weight = ushort.MaxValue,
                displayData = new FWPM_DISPLAY_DATA0
                {
                    name = pSubName,
                    description = pSubDesc
                }
            };

            uint addSubErr = PInvoke.FwpmSubLayerAdd0(engine, &sublayer, default(PSECURITY_DESCRIPTOR));
            if (addSubErr != 0 && addSubErr != FwpEAlreadyExists)
            {
                ThrowIfWfpFailed(addSubErr, "FwpmSubLayerAdd0");
            }
        }
    }

    private static unsafe void DeleteSublayerAndProviderIfPresent(FWPM_ENGINE_HANDLE engine)
    {
        Guid sublayerKey = SublayerKey;
        uint subErr = PInvoke.FwpmSubLayerDeleteByKey0(engine, &sublayerKey);
        if (subErr != 0 && subErr != FwpESublayerNotFound)
        {
            ThrowIfWfpFailed(subErr, "FwpmSubLayerDeleteByKey0");
        }

        Guid providerKey = ProviderKey;
        uint provErr = PInvoke.FwpmProviderDeleteByKey0(engine, &providerKey);
        if (provErr != 0 && provErr != FwpEProviderNotFound)
        {
            ThrowIfWfpFailed(provErr, "FwpmProviderDeleteByKey0");
        }
    }

    private static unsafe void DeleteAllCastFilterRules(FWPM_ENGINE_HANDLE engine)
    {
        var (filterIds, _) = EnumerateCastFilterRules(engine);
        foreach (ulong filterId in filterIds)
        {
            uint delErr = PInvoke.FwpmFilterDeleteById0(engine, filterId);
            ThrowIfWfpFailed(delErr, $"FwpmFilterDeleteById0({filterId})");
        }
    }

    private static unsafe (List<ulong> FilterIds, List<MacAddress> Macs) EnumerateCastFilterRules(FWPM_ENGINE_HANDLE engine)
    {
        var ids = new List<ulong>();
        var macs = new List<MacAddress>();
        FWPM_FILTER_ENUM_HANDLE enumHandle = default;

        // Pass null as enum template because an empty layerKey in FWPM_FILTER_ENUM_TEMPLATE0 fails on Windows.
        uint createErr = PInvoke.FwpmFilterCreateEnumHandle0(engine, null, &enumHandle);
        ThrowIfWfpFailed(createErr, "FwpmFilterCreateEnumHandle0");

        try
        {
            while (true)
            {
                FWPM_FILTER0** entries = null;
                uint numEntries = 0;

                uint enumErr = PInvoke.FwpmFilterEnum0(engine, enumHandle, 256, &entries, &numEntries);
                ThrowIfWfpFailed(enumErr, "FwpmFilterEnum0");

                try
                {
                    if (numEntries == 0 || entries == null)
                    {
                        break;
                    }

                    for (uint i = 0; i < numEntries; i++)
                    {
                        FWPM_FILTER0* f = entries[i];
                        if (f == null || f->providerKey == null || *f->providerKey != ProviderKey)
                        {
                            continue;
                        }

                        ids.Add(f->filterId);

                        if (f->numFilterConditions > 0 && f->filterCondition != null)
                        {
                            for (uint c = 0; c < f->numFilterConditions; c++)
                            {
                                ref readonly var cond = ref f->filterCondition[c];
                                if (cond.fieldKey == PInvoke.FWPM_CONDITION_MAC_REMOTE_ADDRESS &&
                                    cond.conditionValue.type == FWP_DATA_TYPE.FWP_BYTE_ARRAY6_TYPE &&
                                    cond.conditionValue.Anonymous.byteArray6 != null)
                                {
                                    var mac = new MacAddress(
                                        cond.conditionValue.Anonymous.byteArray6->byteArray6.AsReadOnlySpan());
                                    macs.Add(mac);
                                }
                            }
                        }
                    }
                }
                finally
                {
                    if (entries != null)
                    {
                        PInvoke.FwpmFreeMemory0((void**)&entries);
                    }
                }
            }
        }
        finally
        {
            if (!enumHandle.IsNull)
            {
                PInvoke.FwpmFilterDestroyEnumHandle0(engine, enumHandle);
            }
        }

        return (ids, macs);
    }

    private static unsafe void AddMacBlockFilter(
        FWPM_ENGINE_HANDLE engine,
        Guid layerKey,
        MacAddress mac,
        string name,
        string description)
    {
        Guid providerKey = ProviderKey;

        var byteArray = new FWP_BYTE_ARRAY6();
        mac.CopyTo(byteArray.byteArray6.AsSpan());

        var condition = new FWPM_FILTER_CONDITION0
        {
            fieldKey = PInvoke.FWPM_CONDITION_MAC_REMOTE_ADDRESS,
            matchType = FWP_MATCH_TYPE.FWP_MATCH_EQUAL,
            conditionValue = new FWP_CONDITION_VALUE0
            {
                type = FWP_DATA_TYPE.FWP_BYTE_ARRAY6_TYPE
            }
        };
        condition.conditionValue.Anonymous.byteArray6 = &byteArray;

        fixed (char* pName = name)
        fixed (char* pDesc = description)
        {
            var filter = new FWPM_FILTER0
            {
                filterKey = Guid.NewGuid(),
                layerKey = layerKey,
                subLayerKey = SublayerKey,
                providerKey = &providerKey,
                flags = FWPM_FILTER_FLAGS.FWPM_FILTER_FLAG_PERSISTENT,
                numFilterConditions = 1,
                filterCondition = &condition,
                displayData = new FWPM_DISPLAY_DATA0
                {
                    name = pName,
                    description = pDesc
                },
                weight = new FWP_VALUE0
                {
                    type = FWP_DATA_TYPE.FWP_UINT8
                },
                action = new FWPM_ACTION0
                {
                    type = FWP_ACTION_TYPE.FWP_ACTION_BLOCK
                }
            };
            filter.weight.Anonymous.uint8 = 10;

            ulong filterId = 0;
            uint addErr = PInvoke.FwpmFilterAdd0(engine, &filter, default(PSECURITY_DESCRIPTOR), &filterId);
            ThrowIfWfpFailed(addErr, $"FwpmFilterAdd0({name})");
        }
    }

    private static void ThrowIfWfpFailed(uint code, string operation)
    {
        if (code == 0)
        {
            return;
        }

        string hint = code switch
        {
            5 => "Access denied. Administrator permission is required.",
            0x8032000D => "Base Filtering Engine (BFE) is not running or a transaction failed.",
            _ => Marshal.GetPInvokeErrorMessage((int)code)
        };

        throw new InvalidOperationException($"WFP call {operation} failed (0x{code:X8}): {hint}");
    }
}
