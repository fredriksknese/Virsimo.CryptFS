using System.Text;

namespace CryptFsNet.Fs;

/// <summary>How to unlock an existing encrypted directory.</summary>
public sealed class CryptFsOpenOptions
{
    /// <summary>The password. Ignored when <see cref="MasterKey"/> is set.</summary>
    public string? Password { get; set; }

    /// <summary>The password as raw bytes, for callers that avoid strings. Takes precedence over <see cref="Password"/>.</summary>
    public byte[]? PasswordBytes { get; set; }

    /// <summary>An explicit 32-byte master key, bypassing the password and the config file.</summary>
    public byte[]? MasterKey { get; set; }

    /// <summary>Path to gocryptfs.conf. Defaults to the file of that name inside the cipher directory.</summary>
    public string? ConfigPath { get; set; }

    /// <summary>Open without allowing modifications.</summary>
    public bool ReadOnly { get; set; }

    /// <summary>
    /// Format settings used only when there is no config file at all, which is the
    /// "-masterkey plus flags" mode of gocryptfs. When a config file exists it always wins.
    /// </summary>
    public CryptFsFormatOptions Format { get; set; } = new();

    internal byte[] GetPasswordBytes()
    {
        if (PasswordBytes is not null) return PasswordBytes;
        if (Password is not null) return Encoding.UTF8.GetBytes(Password);
        return [];
    }
}

/// <summary>
/// The on-disk format settings that are normally recorded as feature flags in gocryptfs.conf.
/// Only needed when opening a filesystem with a master key and no config file.
/// </summary>
public sealed class CryptFsFormatOptions
{
    /// <summary>File names are stored unencrypted.</summary>
    public bool PlaintextNames { get; set; }

    /// <summary>AES-SIV content encryption.</summary>
    public bool AesSiv { get; set; }

    /// <summary>XChaCha20-Poly1305 content encryption.</summary>
    public bool XChaCha20Poly1305 { get; set; }

    /// <summary>Keys are derived from the master key with HKDF. False only for pre-v1.3 filesystems.</summary>
    public bool Hkdf { get; set; } = true;

    /// <summary>Unpadded base64 for names. False only for pre-v1.3 filesystems.</summary>
    public bool Raw64 { get; set; } = true;

    /// <summary>Over-long names are hashed.</summary>
    public bool LongNames { get; set; } = true;

    /// <summary>Directory IVs are all-zero and no gocryptfs.diriv files exist.</summary>
    public bool DeterministicNames { get; set; }

    /// <summary>Custom name length limit; 0 means the default of 255.</summary>
    public byte LongNameMax { get; set; }
}

/// <summary>Settings for creating a new encrypted directory, mirroring "gocryptfs -init".</summary>
public sealed class CryptFsInitOptions
{
    /// <summary>The password to protect the master key with.</summary>
    public string? Password { get; set; }

    /// <summary>The password as raw bytes. Takes precedence over <see cref="Password"/>.</summary>
    public byte[]? PasswordBytes { get; set; }

    /// <summary>Store file names unencrypted.</summary>
    public bool PlaintextNames { get; set; }

    /// <summary>Use all-zero directory IVs, so no gocryptfs.diriv files are needed.</summary>
    public bool DeterministicNames { get; set; }

    /// <summary>Use AES-SIV instead of AES-GCM for file content.</summary>
    public bool AesSiv { get; set; }

    /// <summary>Use XChaCha20-Poly1305 instead of AES-GCM for file content.</summary>
    public bool XChaCha20Poly1305 { get; set; }

    /// <summary>scrypt cost parameter, as log2(N). Lower values make -init and mounting faster but weaker.</summary>
    public int ScryptLogN { get; set; } = Config.ScryptKdf.DefaultLogN;

    /// <summary>Custom name length limit; 0 means the default of 255.</summary>
    public byte LongNameMax { get; set; }

    /// <summary>An explicit master key instead of a freshly generated random one.</summary>
    public byte[]? MasterKey { get; set; }

    /// <summary>Allow initialising a directory that already has files in it.</summary>
    public bool AllowNonEmpty { get; set; }

    internal byte[] GetPasswordBytes()
    {
        if (PasswordBytes is not null) return PasswordBytes;
        if (Password is not null) return Encoding.UTF8.GetBytes(Password);
        return [];
    }
}
