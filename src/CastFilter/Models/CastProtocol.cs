using System.Text.Json.Serialization;

namespace CastFilter.Models;

[JsonConverter(typeof(JsonStringEnumConverter))]
public enum CastProtocol
{
    GoogleCast,
    SpotifyConnect,
    Dial,
    Dlna,
    AirPlay,
    Manual
}

public static class CastProtocolExtensions
{
    public static string ToDisplayLabel(this CastProtocol protocol) => protocol switch
    {
        CastProtocol.GoogleCast => "Chromecast",
        CastProtocol.SpotifyConnect => "Spotify",
        CastProtocol.Dial => "DIAL / TV",
        CastProtocol.Dlna => "DLNA",
        CastProtocol.AirPlay => "AirPlay",
        CastProtocol.Manual => "Manual",
        _ => protocol.ToString()
    };
}
