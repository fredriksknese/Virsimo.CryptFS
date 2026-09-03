namespace CryptFsNet.Config;

/// <summary>
/// Feature flags stored in gocryptfs.conf. They work like ext4 superblock flags: a filesystem
/// carrying a flag we do not understand is refused rather than silently misread.
/// </summary>
public enum FeatureFlag
{
    /// <summary>File names are not encrypted.</summary>
    PlaintextNames,
    /// <summary>A per-directory IV file (gocryptfs.diriv) is used.</summary>
    DirIV,
    /// <summary>EME (ECB-Mix-ECB) file name encryption. Mandatory since gocryptfs v1.0.</summary>
    EMENames,
    /// <summary>128-bit GCM IVs. Mandatory since v1.0, except with XChaCha20Poly1305.</summary>
    GCMIV128,
    /// <summary>File names longer than the limit are hashed instead of rejected.</summary>
    LongNames,
    /// <summary>A custom name length limit is stored in the config file.</summary>
    LongNameMax,
    /// <summary>AES-SIV content encryption.</summary>
    AESSIV,
    /// <summary>Unpadded (raw) base64 for file names.</summary>
    Raw64,
    /// <summary>Keys for GCM, EME and SIV are derived from the master key with HKDF.</summary>
    HKDF,
    /// <summary>The master key is protected by a FIDO2 token instead of a password.</summary>
    FIDO2,
    /// <summary>XChaCha20-Poly1305 content encryption.</summary>
    XChaCha20Poly1305,
}

/// <summary>Maps <see cref="FeatureFlag"/> values to and from their on-disk spelling.</summary>
public static class FeatureFlags
{
    private static readonly Dictionary<FeatureFlag, string> Names = new()
    {
        [FeatureFlag.PlaintextNames] = "PlaintextNames",
        [FeatureFlag.DirIV] = "DirIV",
        [FeatureFlag.EMENames] = "EMENames",
        [FeatureFlag.GCMIV128] = "GCMIV128",
        [FeatureFlag.LongNames] = "LongNames",
        [FeatureFlag.LongNameMax] = "LongNameMax",
        [FeatureFlag.AESSIV] = "AESSIV",
        [FeatureFlag.Raw64] = "Raw64",
        [FeatureFlag.HKDF] = "HKDF",
        [FeatureFlag.FIDO2] = "FIDO2",
        [FeatureFlag.XChaCha20Poly1305] = "XChaCha20Poly1305",
    };

    private static readonly HashSet<string> Known = [.. Names.Values];

    /// <summary>The on-disk name of a flag.</summary>
    public static string Name(this FeatureFlag flag) => Names[flag];

    /// <summary>True if we understand the given on-disk flag name.</summary>
    public static bool IsKnown(string flag) => Known.Contains(flag);
}
