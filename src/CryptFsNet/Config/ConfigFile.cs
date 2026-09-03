using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Serialization;

using CryptFsNet.Storage;

namespace CryptFsNet.Config;

/// <summary>
/// Parameters for FIDO2-protected filesystems. This library can read and preserve them, but it
/// cannot talk to a token, so such filesystems can only be opened with an explicit master key.
/// </summary>
public sealed class Fido2Params
{
    public byte[] CredentialID { get; set; } = [];
    public byte[] HMACSalt { get; set; } = [];
    public string[]? AssertOptions { get; set; }
}

/// <summary>
/// The contents of gocryptfs.conf: the wrapped master key, the scrypt parameters that protect it,
/// and the feature flags describing the on-disk format. Port of gocryptfs's
/// <c>internal/configfile</c>.
///
/// The JSON is written byte-for-byte in gocryptfs's layout (tab indented, same property order)
/// so a config written here is indistinguishable from one written by gocryptfs.
/// </summary>
public sealed class ConfigFile
{
    /// <summary>Default config file name. "." never occurs in base64url, so it cannot clash with an encrypted name.</summary>
    public const string DefaultName = "gocryptfs.conf";

    /// <summary>Config file name used by reverse mode, where it lives next to the plaintext.</summary>
    public const string ReverseName = ".gocryptfs.reverse.conf";

    private static readonly JsonSerializerOptions SerializerOptions = new()
    {
        WriteIndented = true,
        IndentCharacter = '\t',
        IndentSize = 1,
        // gocryptfs writes LF regardless of platform; keep the file byte-identical everywhere.
        NewLine = "\n",
        PropertyNameCaseInsensitive = true,
        DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingDefault,
        Encoder = System.Text.Encodings.Web.JavaScriptEncoder.UnsafeRelaxedJsonEscaping,
    };

    /// <summary>
    /// The gocryptfs version string of whoever created this filesystem. Documentation for humans
    /// only; <see cref="FeatureFlags"/> carries the technical facts.
    /// </summary>
    public string? Creator { get; set; }

    /// <summary>The master key, encrypted with a key derived from the password via scrypt.</summary>
    public byte[] EncryptedKey { get; set; } = [];

    /// <summary>Parameters of the scrypt key derivation.</summary>
    public ScryptKdf ScryptObject { get; set; } = new();

    /// <summary>On-disk-format version. Always 2.</summary>
    public ushort Version { get; set; }

    /// <summary>Enabled feature flags, by on-disk name.</summary>
    public List<string> FeatureFlags { get; set; } = [];

    /// <summary>FIDO2 parameters, when the filesystem is token-protected.</summary>
    [JsonPropertyName("FIDO2")]
    public Fido2Params? Fido2 { get; set; }

    /// <summary>Custom name length limit; 0 means the default of 255.</summary>
    public byte LongNameMax { get; set; }

    /// <summary>Path this config was loaded from or will be written to. Not part of the JSON.</summary>
    [JsonIgnore]
    public string? FileName { get; set; }

    /// <summary>
    /// The store <see cref="FileName"/> is a path in, when the config did not come from an
    /// ordinary local file. Null means the local file system.
    /// </summary>
    [JsonIgnore]
    public IFileStore? Store { get; set; }

    // ---- feature flag helpers ---------------------------------------------

    /// <summary>True if the given feature flag is enabled.</summary>
    public bool IsFeatureFlagSet(FeatureFlag flag) => FeatureFlags.Contains(flag.Name());

    /// <summary>Enables a feature flag, ignoring a repeated call.</summary>
    public void SetFeatureFlag(FeatureFlag flag)
    {
        if (IsFeatureFlagSet(flag)) return;
        FeatureFlags.Add(flag.Name());
    }

    /// <summary>Which content encryption algorithm this filesystem uses.</summary>
    public AeadBackend ContentEncryption()
    {
        Validate();
        if (IsFeatureFlagSet(FeatureFlag.XChaCha20Poly1305)) return AeadBackend.XChaCha20Poly1305;
        if (IsFeatureFlagSet(FeatureFlag.AESSIV)) return AeadBackend.AesSiv512;
        // The absence of the other flags means AES-GCM, the oldest algorithm.
        return AeadBackend.AesGcm256;
    }

    // ---- load / save -------------------------------------------------------

    /// <summary>Loads and validates a config file from the local file system.</summary>
    public static ConfigFile Load(string fileName) => Load(null, fileName);

    /// <summary>
    /// Loads and validates a config file from <paramref name="store"/>, or from the local file
    /// system when it is null.
    /// </summary>
    public static ConfigFile Load(IFileStore? store, string fileName)
    {
        byte[] json;
        try
        {
            json = store is null ? File.ReadAllBytes(fileName) : store.ReadAllBytes(fileName);
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException)
        {
            throw new CryptFsConfigException($"could not read {fileName}: {e.Message}");
        }
        if (json.Length == 0) throw new CryptFsConfigException("config file is empty");

        ConfigFile? cf;
        try
        {
            cf = JsonSerializer.Deserialize<ConfigFile>(json, SerializerOptions);
        }
        catch (JsonException e)
        {
            throw new CryptFsConfigException($"failed to parse {fileName}: {e.Message}");
        }
        if (cf is null) throw new CryptFsConfigException($"failed to parse {fileName}");

        cf.FileName = fileName;
        cf.Store = store;
        cf.Validate();
        return cf;
    }

    /// <summary>Loads a config file and unwraps the master key with <paramref name="password"/>.</summary>
    public static (byte[] MasterKey, ConfigFile Config) LoadAndDecrypt(string fileName, ReadOnlySpan<byte> password)
    {
        var cf = Load(fileName);
        return (cf.DecryptMasterKey(password), cf);
    }

    /// <summary>
    /// Serializes to JSON in gocryptfs's exact layout: tab indented, trailing newline.
    /// </summary>
    public string ToJson()
    {
        Validate();
        return JsonSerializer.Serialize(this, SerializerOptions) + "\n";
    }

    /// <summary>
    /// Writes the config to <see cref="FileName"/> via a temporary file and a rename, so a
    /// password change replaces it atomically.
    /// </summary>
    public void WriteFile(string? fileName = null)
    {
        fileName ??= FileName ?? throw new InvalidOperationException("no file name set");
        FileName = fileName;

        string tmp = fileName + ".tmp";
        byte[] bytes = System.Text.Encoding.UTF8.GetBytes(ToJson());

        // gocryptfs creates the file with 0400: it should be kept secret and never rewritten
        // in place. On Windows there is no direct equivalent, so we only ensure exclusivity.
        if (Store is { } store)
        {
            store.DeleteFile(tmp);
            store.WriteAllBytes(tmp, bytes, exclusive: true);
            store.Move(tmp, fileName, overwrite: true);
            return;
        }

        using (var fs = new FileStream(tmp, FileMode.CreateNew, FileAccess.Write, FileShare.None))
        {
            fs.Write(bytes);
            fs.Flush(flushToDisk: true);
        }
        File.Move(tmp, fileName, overwrite: true);
    }

    // ---- master key wrapping ----------------------------------------------

    /// <summary>
    /// Decrypts the master key stored in <see cref="EncryptedKey"/>.
    /// </summary>
    /// <exception cref="CryptFsPasswordException">The password is wrong.</exception>
    public byte[] DecryptMasterKey(ReadOnlySpan<byte> password)
    {
        if (password.Length == 0) throw new CryptFsPasswordException("password is empty");

        byte[] scryptHash = ScryptObject.DeriveKey(password);
        try
        {
            using var ce = KeyEncrypter(scryptHash, IsFeatureFlagSet(FeatureFlag.HKDF));
            try
            {
                return ce.Value.DecryptBlock(EncryptedKey, 0, null);
            }
            catch (CryptFsFormatException)
            {
                throw new CryptFsPasswordException("Password incorrect.");
            }
        }
        finally
        {
            CryptographicOperations.ZeroMemory(scryptHash);
        }
    }

    /// <summary>
    /// Wraps <paramref name="key"/> with a fresh scrypt hash of <paramref name="password"/> and
    /// stores the result in <see cref="EncryptedKey"/>. Call after the feature flags are set,
    /// because the HKDF flag changes the wrapping.
    /// </summary>
    public void EncryptKey(ReadOnlySpan<byte> key, ReadOnlySpan<byte> password, int logN)
    {
        ScryptObject = ScryptKdf.Create(logN);
        byte[] scryptHash = ScryptObject.DeriveKey(password);
        try
        {
            using var ce = KeyEncrypter(scryptHash, IsFeatureFlagSet(FeatureFlag.HKDF));
            EncryptedKey = ce.Value.EncryptBlock(key, 0, null);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(scryptHash);
        }
    }

    /// <summary>
    /// The master key is always wrapped with AES-GCM. gocryptfs v1.2 and older used 96-bit IVs
    /// here; the HKDF feature flag (v1.3) also switched this to 128 bits.
    /// </summary>
    private static DisposableContentEnc KeyEncrypter(byte[] scryptHash, bool useHkdf)
    {
        int ivBits = useHkdf ? ContentEnc.DefaultIvBits : 96;
        var core = CryptoCore.Create(scryptHash, AeadBackend.AesGcm256, ivBits, useHkdf);
        return new DisposableContentEnc(new ContentEnc(core, ContentEnc.DefaultPlainBlockSize), core);
    }

    private readonly struct DisposableContentEnc(ContentEnc value, CryptoCore core) : IDisposable
    {
        public ContentEnc Value { get; } = value;
        public void Dispose() => core.Dispose();
    }

    // ---- creation ----------------------------------------------------------

    /// <summary>Options for creating a new filesystem, mirroring gocryptfs's -init flags.</summary>
    public sealed class CreateArgs
    {
        public required string FileName { get; init; }

        /// <summary>Where to write it; null means the local file system.</summary>
        public IFileStore? Store { get; init; }
        public required byte[] Password { get; init; }
        public bool PlaintextNames { get; init; }
        public bool DeterministicNames { get; init; }
        public bool AesSiv { get; init; }
        public bool XChaCha20Poly1305 { get; init; }
        public int LogN { get; init; } = ScryptKdf.DefaultLogN;
        public string Creator { get; init; } = BuildInfo.Creator;
        public byte LongNameMax { get; init; }
        /// <summary>Explicit master key; a random one is generated when null.</summary>
        public byte[]? MasterKey { get; init; }
    }

    /// <summary>
    /// Creates a config file with a random (or supplied) master key, wrapped with the password,
    /// and writes it to disk. Returns the config plus the master key it holds.
    /// </summary>
    public static (ConfigFile Config, byte[] MasterKey) Create(CreateArgs args)
    {
        var cf = new ConfigFile
        {
            FileName = args.FileName,
            Store = args.Store,
            Creator = args.Creator,
            Version = FileHeader.CurrentVersion,
        };

        cf.SetFeatureFlag(FeatureFlag.HKDF);
        if (args.XChaCha20Poly1305)
        {
            cf.SetFeatureFlag(FeatureFlag.XChaCha20Poly1305);
        }
        else
        {
            // 128-bit IVs are mandatory for AES-GCM (the algorithm default is 96) and AES-SIV.
            cf.SetFeatureFlag(FeatureFlag.GCMIV128);
        }

        if (args.PlaintextNames)
        {
            cf.SetFeatureFlag(FeatureFlag.PlaintextNames);
        }
        else
        {
            if (!args.DeterministicNames) cf.SetFeatureFlag(FeatureFlag.DirIV);
            // 0 means "use the default" and 255 *is* the default, so neither has to be stored.
            if (args.LongNameMax != 0 && args.LongNameMax != 255)
            {
                cf.LongNameMax = args.LongNameMax;
                cf.SetFeatureFlag(FeatureFlag.LongNameMax);
            }
            cf.SetFeatureFlag(FeatureFlag.EMENames);
            cf.SetFeatureFlag(FeatureFlag.LongNames);
            cf.SetFeatureFlag(FeatureFlag.Raw64);
        }
        if (args.AesSiv) cf.SetFeatureFlag(FeatureFlag.AESSIV);

        // Catch invalid flag combinations before doing expensive work.
        cf.ScryptObject = ScryptKdf.Create(args.LogN);
        cf.Validate();

        byte[] masterKey = args.MasterKey ?? Crypto.RandomBytes.Get(CryptoCore.KeyLen);
        cf.EncryptKey(masterKey, args.Password, args.LogN);
        cf.WriteFile();
        return (cf, masterKey);
    }

    // ---- validation --------------------------------------------------------

    /// <summary>Checks that the combination of settings makes sense and is supported.</summary>
    public void Validate()
    {
        if (Version != FileHeader.CurrentVersion)
            throw new CryptFsConfigException($"unsupported on-disk format {Version}");

        ScryptObject.Validate();

        foreach (string flag in FeatureFlags)
        {
            if (!Config.FeatureFlags.IsKnown(flag)) throw new CryptFsConfigException($"unknown feature flag \"{flag}\"");
        }

        // File content encryption
        if (IsFeatureFlagSet(FeatureFlag.XChaCha20Poly1305) && IsFeatureFlagSet(FeatureFlag.AESSIV))
            throw new CryptFsConfigException("can't have both XChaCha20Poly1305 and AESSIV feature flags");
        if (IsFeatureFlagSet(FeatureFlag.AESSIV) && !IsFeatureFlagSet(FeatureFlag.GCMIV128))
            throw new CryptFsConfigException("AESSIV requires GCMIV128 feature flag");
        if (IsFeatureFlagSet(FeatureFlag.XChaCha20Poly1305))
        {
            if (IsFeatureFlagSet(FeatureFlag.GCMIV128))
                throw new CryptFsConfigException("XChaCha20Poly1305 conflicts with GCMIV128 feature flag");
            if (!IsFeatureFlagSet(FeatureFlag.HKDF))
                throw new CryptFsConfigException("XChaCha20Poly1305 requires HKDF feature flag");
        }
        if (!IsFeatureFlagSet(FeatureFlag.XChaCha20Poly1305) && !IsFeatureFlagSet(FeatureFlag.AESSIV)
            && !IsFeatureFlagSet(FeatureFlag.GCMIV128))
        {
            throw new CryptFsConfigException("AES-GCM requires GCMIV128 feature flag");
        }

        // Filename encryption
        if (IsFeatureFlagSet(FeatureFlag.PlaintextNames))
        {
            foreach (var conflicting in new[] { FeatureFlag.EMENames, FeatureFlag.DirIV, FeatureFlag.LongNames, FeatureFlag.Raw64, FeatureFlag.LongNameMax })
            {
                if (IsFeatureFlagSet(conflicting))
                    throw new CryptFsConfigException($"PlaintextNames conflicts with {conflicting.Name()} feature flag");
            }
        }
        if (LongNameMax != 0 && !IsFeatureFlagSet(FeatureFlag.LongNameMax))
            throw new CryptFsConfigException($"LongNameMax={LongNameMax} but the LongNameMax feature flag is NOT set");
        if (LongNameMax == 0 && IsFeatureFlagSet(FeatureFlag.LongNameMax))
            throw new CryptFsConfigException("LongNameMax=0 but the LongNameMax feature flag IS set");
    }
}
