using System;
using System.Globalization;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace CastFilter.Models;

/// <summary>
/// Immutable 6-byte IEEE 802 MAC address with canonical uppercase colon formatting.
/// </summary>
[JsonConverter(typeof(MacAddressJsonConverter))]
public readonly struct MacAddress : IEquatable<MacAddress>, IComparable<MacAddress>
{
    private readonly byte _b0;
    private readonly byte _b1;
    private readonly byte _b2;
    private readonly byte _b3;
    private readonly byte _b4;
    private readonly byte _b5;

    public MacAddress(ReadOnlySpan<byte> bytes)
    {
        if (bytes.Length != 6)
        {
            throw new ArgumentException("MAC address must be exactly 6 bytes.", nameof(bytes));
        }

        _b0 = bytes[0];
        _b1 = bytes[1];
        _b2 = bytes[2];
        _b3 = bytes[3];
        _b4 = bytes[4];
        _b5 = bytes[5];
    }

    public MacAddress(byte b0, byte b1, byte b2, byte b3, byte b4, byte b5)
    {
        _b0 = b0;
        _b1 = b1;
        _b2 = b2;
        _b3 = b3;
        _b4 = b4;
        _b5 = b5;
    }

    public byte[] ToBytes() => [_b0, _b1, _b2, _b3, _b4, _b5];

    public void CopyTo(Span<byte> destination)
    {
        if (destination.Length < 6)
        {
            throw new ArgumentException("Destination span must hold at least 6 bytes.", nameof(destination));
        }

        destination[0] = _b0;
        destination[1] = _b1;
        destination[2] = _b2;
        destination[3] = _b3;
        destination[4] = _b4;
        destination[5] = _b5;
    }

    public bool IsZero => (_b0 | _b1 | _b2 | _b3 | _b4 | _b5) == 0;

    public bool IsBroadcast => _b0 == 0xFF && _b1 == 0xFF && _b2 == 0xFF && _b3 == 0xFF && _b4 == 0xFF && _b5 == 0xFF;

    /// <summary>
    /// True if the I/G (individual/group) least significant bit of the first octet is set.
    /// </summary>
    public bool IsMulticast => (_b0 & 0x01) != 0;

    public bool IsValidUnicastDeviceMac => !IsZero && !IsBroadcast && !IsMulticast;

    public static bool TryParse(string? input, out MacAddress mac)
    {
        mac = default;
        if (string.IsNullOrWhiteSpace(input))
        {
            return false;
        }

        var trimmed = input.Trim();
        Span<char> hex = stackalloc char[12];
        int count = 0;

        foreach (char c in trimmed)
        {
            if (c is ':' or '-' or '.')
            {
                continue;
            }

            if (!Uri.IsHexDigit(c))
            {
                return false;
            }

            if (count >= 12)
            {
                return false;
            }

            hex[count++] = c;
        }

        if (count != 12)
        {
            return false;
        }

        Span<byte> bytes = stackalloc byte[6];
        for (int i = 0; i < 6; i++)
        {
            if (!byte.TryParse(hex.Slice(i * 2, 2), NumberStyles.HexNumber, CultureInfo.InvariantCulture, out bytes[i]))
            {
                return false;
            }
        }

        mac = new MacAddress(bytes);
        return true;
    }

    public static MacAddress Parse(string input)
    {
        if (!TryParse(input, out var mac))
        {
            throw new FormatException($"Invalid MAC address: '{input}'.");
        }
        return mac;
    }

    public override string ToString() =>
        $"{_b0:X2}:{_b1:X2}:{_b2:X2}:{_b3:X2}:{_b4:X2}:{_b5:X2}";

    public bool Equals(MacAddress other) =>
        _b0 == other._b0 && _b1 == other._b1 && _b2 == other._b2 &&
        _b3 == other._b3 && _b4 == other._b4 && _b5 == other._b5;

    public override bool Equals(object? obj) => obj is MacAddress other && Equals(other);

    public override int GetHashCode() => HashCode.Combine(_b0, _b1, _b2, _b3, _b4, _b5);

    public int CompareTo(MacAddress other)
    {
        int cmp = _b0.CompareTo(other._b0);
        if (cmp != 0) return cmp;
        cmp = _b1.CompareTo(other._b1);
        if (cmp != 0) return cmp;
        cmp = _b2.CompareTo(other._b2);
        if (cmp != 0) return cmp;
        cmp = _b3.CompareTo(other._b3);
        if (cmp != 0) return cmp;
        cmp = _b4.CompareTo(other._b4);
        if (cmp != 0) return cmp;
        return _b5.CompareTo(other._b5);
    }

    public static bool operator ==(MacAddress left, MacAddress right) => left.Equals(right);
    public static bool operator !=(MacAddress left, MacAddress right) => !left.Equals(right);
}

public sealed class MacAddressJsonConverter : JsonConverter<MacAddress>
{
    public override MacAddress Read(ref Utf8JsonReader reader, Type typeToConvert, JsonSerializerOptions options)
    {
        var str = reader.GetString();
        if (!MacAddress.TryParse(str, out var mac))
        {
            throw new JsonException($"Invalid MAC address in JSON: '{str}'.");
        }
        return mac;
    }

    public override void Write(Utf8JsonWriter writer, MacAddress value, JsonSerializerOptions options)
    {
        writer.WriteStringValue(value.ToString());
    }
}
