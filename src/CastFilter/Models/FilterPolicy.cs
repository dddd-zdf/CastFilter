using System.Collections.Generic;

namespace CastFilter.Models;

public sealed class FilterPolicy
{
    public int Version { get; set; } = 1;
    public List<BlockEntry> BlockedDevices { get; set; } = [];
}
