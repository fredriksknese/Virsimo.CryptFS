using System.Text.Json.Serialization;
using CryptFsNet.Crypto;

namespace CryptFsNet.Config;

/// <summary>
/// The scrypt parameters stored in gocryptfs.conf, used to turn the password into a key that
/// wraps the master key.
/// </summary>
public sealed class ScryptKdf
{
    /// <summary>
    /// The default scrypt logN. N = 2^16 uses 64 MiB of memory.
    /// </summary>
    public const int DefaultLogN = 16;

    // Lower bounds, rejected so a doctored gocryptfs.conf cannot weaken the KDF.
    private const int MinR = 8;
    private const int MinP = 1;
    private const int MinLogN = 10;
    private const int MinSaltLen = 32;

    /// <summary>Random salt passed to scrypt.</summary>
    [JsonPropertyName("Salt")]
    public byte[] Salt { get; set; } = [];

    /// <summary>scrypt CPU/memory cost parameter.</summary>
    [JsonPropertyName("N")]
    public int N { get; set; }

    /// <summary>scrypt block size parameter. Always 8.</summary>
    [JsonPropertyName("R")]
    public int R { get; set; }

    /// <summary>scrypt parallelization parameter. Always 1.</summary>
    [JsonPropertyName("P")]
    public int P { get; set; }

    /// <summary>Output length in bytes.</summary>
    [JsonPropertyName("KeyLen")]
    public int KeyLen { get; set; }

    /// <summary>Creates fresh parameters with a random salt. Pass 0 for the default logN.</summary>
    public static ScryptKdf Create(int logN)
    {
        return new ScryptKdf
        {
            Salt = RandomBytes.Get(CryptoCore.KeyLen),
            N = 1 << (logN <= 0 ? DefaultLogN : logN),
            R = 8,
            P = 1,
            KeyLen = CryptoCore.KeyLen,
        };
    }

    /// <summary>N is stored, but logN is what humans work with.</summary>
    [JsonIgnore]
    public int LogN => (int)Math.Round(Math.Log2(N));

    /// <summary>Derives the password-based key.</summary>
    public byte[] DeriveKey(ReadOnlySpan<byte> password)
    {
        Validate();
        return Scrypt.DeriveKey(password, Salt, N, R, P, KeyLen);
    }

    /// <summary>Throws if any parameter is below the hardcoded minimum.</summary>
    public void Validate()
    {
        if (N < 1 << MinLogN) throw new CryptFsConfigException("scryptn below 10 is too low to make sense");
        if (R < MinR) throw new CryptFsConfigException($"scrypt parameter R below minimum: value={R}, min={MinR}");
        if (P < MinP) throw new CryptFsConfigException($"scrypt parameter P below minimum: value={P}, min={MinP}");
        if (Salt.Length < MinSaltLen) throw new CryptFsConfigException($"scrypt salt length below minimum: value={Salt.Length}, min={MinSaltLen}");
        if (KeyLen < CryptoCore.KeyLen) throw new CryptFsConfigException($"scrypt parameter KeyLen below minimum: value={KeyLen}, min={CryptoCore.KeyLen}");
    }
}
