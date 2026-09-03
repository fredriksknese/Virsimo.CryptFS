namespace CryptFsNet.Names;

/// <summary>
/// base64url (RFC 4648 section 5) with or without "=" padding, decoding in Go's "strict" mode:
/// trailing padding bits must be zero, and CR/LF are rejected rather than ignored.
///
/// gocryptfs uses the padded form for filesystems created before the Raw64 feature flag, and the
/// unpadded form for everything newer.
/// </summary>
public sealed class Base64Url
{
    private const string Alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    private static readonly sbyte[] Decode = BuildDecodeTable();

    /// <summary>Padded base64url, as used without the Raw64 feature flag.</summary>
    public static readonly Base64Url Padded = new(raw: false);

    /// <summary>Unpadded base64url, as used with the Raw64 feature flag.</summary>
    public static readonly Base64Url Raw = new(raw: true);

    private readonly bool _raw;

    private Base64Url(bool raw) => _raw = raw;

    /// <summary>True if this encoding omits "=" padding.</summary>
    public bool IsRaw => _raw;

    private static sbyte[] BuildDecodeTable()
    {
        var table = new sbyte[128];
        Array.Fill(table, (sbyte)-1);
        for (int i = 0; i < Alphabet.Length; i++) table[Alphabet[i]] = (sbyte)i;
        return table;
    }

    /// <summary>Number of characters needed to encode <paramref name="byteCount"/> bytes.</summary>
    public int EncodedLength(int byteCount) => _raw ? (byteCount * 8 + 5) / 6 : (byteCount + 2) / 3 * 4;

    public string EncodeToString(ReadOnlySpan<byte> data)
    {
        if (data.IsEmpty) return string.Empty;

        int fullGroups = data.Length / 3;
        int remainder = data.Length % 3;
        var sb = new System.Text.StringBuilder(EncodedLength(data.Length));

        for (int i = 0; i < fullGroups; i++)
        {
            int v = (data[i * 3] << 16) | (data[i * 3 + 1] << 8) | data[i * 3 + 2];
            sb.Append(Alphabet[(v >> 18) & 0x3F]);
            sb.Append(Alphabet[(v >> 12) & 0x3F]);
            sb.Append(Alphabet[(v >> 6) & 0x3F]);
            sb.Append(Alphabet[v & 0x3F]);
        }

        if (remainder == 1)
        {
            int v = data[^1] << 16;
            sb.Append(Alphabet[(v >> 18) & 0x3F]);
            sb.Append(Alphabet[(v >> 12) & 0x3F]);
            if (!_raw) sb.Append("==");
        }
        else if (remainder == 2)
        {
            int v = (data[^2] << 16) | (data[^1] << 8);
            sb.Append(Alphabet[(v >> 18) & 0x3F]);
            sb.Append(Alphabet[(v >> 12) & 0x3F]);
            sb.Append(Alphabet[(v >> 6) & 0x3F]);
            if (!_raw) sb.Append('=');
        }

        return sb.ToString();
    }

    /// <summary>Decodes, throwing <see cref="FormatException"/> on any deviation from the encoding.</summary>
    public byte[] DecodeString(string s)
    {
        if (!TryDecodeString(s, out byte[]? result, out string? error)) throw new FormatException(error);
        return result!;
    }

    /// <summary>Decodes, returning false instead of throwing. Used on untrusted directory entries.</summary>
    public bool TryDecodeString(string s, out byte[]? result, out string? error)
    {
        result = null;
        error = null;

        if (s.Length == 0)
        {
            result = [];
            return true;
        }

        int dataLen = s.Length;
        int padding = 0;
        if (!_raw)
        {
            if (s.Length % 4 != 0)
            {
                error = "base64: length is not a multiple of 4";
                return false;
            }
            while (padding < 2 && dataLen > 0 && s[dataLen - 1] == '=')
            {
                padding++;
                dataLen--;
            }
            if (dataLen > 0 && s[dataLen - 1] == '=')
            {
                error = "base64: too much padding";
                return false;
            }
        }
        if (dataLen % 4 == 1)
        {
            error = "base64: invalid length";
            return false;
        }
        if (!_raw && (dataLen % 4 == 0) != (padding == 0))
        {
            error = "base64: incorrect padding";
            return false;
        }

        int outLen = dataLen * 6 / 8;
        var output = new byte[outLen];
        int bits = 0, accumulator = 0, outPos = 0;

        for (int i = 0; i < dataLen; i++)
        {
            char c = s[i];
            sbyte v = c < 128 ? Decode[c] : (sbyte)-1;
            if (v < 0)
            {
                error = $"base64: invalid character '{c}'";
                return false;
            }
            accumulator = (accumulator << 6) | (byte)v;
            bits += 6;
            if (bits >= 8)
            {
                bits -= 8;
                output[outPos++] = (byte)(accumulator >> bits);
            }
        }

        // Strict mode: the leftover bits of the final character must be zero.
        if (bits > 0 && (accumulator & ((1 << bits) - 1)) != 0)
        {
            error = "base64: non-zero padding bits";
            return false;
        }

        result = output;
        return true;
    }
}
