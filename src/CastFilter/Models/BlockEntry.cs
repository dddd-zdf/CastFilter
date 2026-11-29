using System;
using System.Collections.Generic;

namespace CastFilter.Models;

public sealed class BlockEntry
{
    public string Mac { get; set; } = string.Empty;
    public string Label { get; set; } = string.Empty;
    public string? Model { get; set; }
    public string? LastKnownIp { get; set; }
    public List<CastProtocol> Protocols { get; set; } = [];
    public DateTimeOffset AddedUtc { get; set; } = DateTimeOffset.UtcNow;
}
