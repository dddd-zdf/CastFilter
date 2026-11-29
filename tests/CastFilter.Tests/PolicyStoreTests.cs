using System;
using System.IO;
using CastFilter.Models;
using CastFilter.Storage;

namespace CastFilter.Tests;

public sealed class PolicyStoreTests : IDisposable
{
    private readonly string _tempDir;

    public PolicyStoreTests()
    {
        _tempDir = Path.Combine(Path.GetTempPath(), "CastFilterTests", Guid.NewGuid().ToString("N"));
    }

    [Fact]
    public void SaveAndLoad_RoundTripsPolicyAndAppliedState()
    {
        var store = new PolicyStore(_tempDir);

        var policy = new FilterPolicy
        {
            Version = 1,
            BlockedDevices =
            [
                new BlockEntry
                {
                    Mac = "3C:5A:B4:11:22:33",
                    Label = "Tenant TV",
                    Model = "Chromecast",
                    LastKnownIp = "192.168.1.90",
                    Protocols = [CastProtocol.GoogleCast, CastProtocol.Dial]
                }
            ]
        };

        var state = new AppliedState
        {
            AppliedUtc = DateTimeOffset.UtcNow,
            FilterCount = 2,
            BlockedMacs = ["3C:5A:B4:11:22:33"],
            ProviderActive = true
        };

        store.SavePolicy(policy);
        store.SaveAppliedState(state);

        var loadedPolicy = store.LoadPolicy();
        var loadedState = store.LoadAppliedState();

        var entry = Assert.Single(loadedPolicy.BlockedDevices);
        Assert.Equal("3C:5A:B4:11:22:33", entry.Mac);
        Assert.Equal("Tenant TV", entry.Label);
        Assert.Equal(2, loadedState.FilterCount);
        Assert.True(loadedState.ProviderActive);
        Assert.Single(loadedState.BlockedMacs);
    }

    public void Dispose()
    {
        if (Directory.Exists(_tempDir))
        {
            Directory.Delete(_tempDir, recursive: true);
        }
    }
}
