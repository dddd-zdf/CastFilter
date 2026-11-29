using System;
using System.Collections.Generic;

namespace CastFilter.Models;

public sealed class AppliedState
{
    public DateTimeOffset? AppliedUtc { get; set; }
    public int FilterCount { get; set; }
    public List<string> BlockedMacs { get; set; } = [];
    public bool ProviderActive { get; set; }
}
