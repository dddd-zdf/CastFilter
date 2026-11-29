using System;
using System.Collections.Generic;

namespace CastFilter.Models;

public sealed class DiscoveredDevice
{
    public string Id { get; set; } = string.Empty;
    public string Name { get; set; } = string.Empty;
    public string? Model { get; set; }
    public string? Manufacturer { get; set; }
    public MacAddress? Mac { get; set; }
    public List<string> IpAddresses { get; set; } = [];
    public HashSet<CastProtocol> Protocols { get; set; } = [];
    public bool IsRoutedBehindGateway { get; set; }
    public bool IsLocalHost { get; set; }
    public DateTimeOffset LastSeenUtc { get; set; } = DateTimeOffset.UtcNow;
}
