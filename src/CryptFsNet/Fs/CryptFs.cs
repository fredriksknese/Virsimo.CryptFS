using System.Security.Cryptography;
using System.Text;
using CryptFsNet.Config;
using CryptFsNet.Crypto;
using CryptFsNet.Names;
using CryptFsNet.Storage;

namespace CryptFsNet.Fs;

/// <summary>
/// An open gocryptfs encrypted directory, presented as a plaintext file system.
///
/// This is the forward-mode equivalent of what gocryptfs mounts over FUSE, but driven through
/// ordinary method calls instead of kernel operations: paths are plaintext and "/" separated and
/// relative to the root of the vault, and the class translates them to the encrypted names on
/// disk, reading and writing the per-directory IV files and long-name files as it goes.
/// </summary>
public sealed class CryptFs : IDisposable
{
    private readonly CryptoCore _core;
    private readonly NameTransform? _nameTransform;
    private readonly Dictionary<string, byte[]> _dirIvCache = new(StringComparer.Ordinal);
    private readonly byte[] _masterKey;
    private readonly IFileStore _store;
    private readonly bool _ownsStore;
    private bool _disposed;

    private CryptFs(IFileStore store, bool ownsStore, ConfigFile? config, CryptoCore core, ContentEnc contentEnc,
        NameTransform? nameTransform, bool plaintextNames, bool deterministicNames, byte[] masterKey, bool readOnly)
    {
        _store = store;
        _ownsStore = ownsStore;
        CipherDir = store.Describe();
        Config = config;
        _core = core;
        ContentEnc = contentEnc;
        _nameTransform = nameTransform;
        PlaintextNames = plaintextNames;
        DeterministicNames = deterministicNames;
        _masterKey = masterKey;
        IsReadOnly = readOnly;
    }

    /// <summary>
    /// The encrypted directory, as its store names it: an absolute local path for an ordinary
    /// directory, or whatever a remote store calls its root.
    /// </summary>
    public string CipherDir { get; }

    /// <summary>The storage the ciphertext lives on.</summary>
    public IFileStore Store => _store;

    /// <summary>The parsed gocryptfs.conf, or null when opened with a master key and no config file.</summary>
    public ConfigFile? Config { get; }

    /// <summary>Content encryption for this filesystem.</summary>
    public ContentEnc ContentEnc { get; }

    /// <summary>Name encryption, or null in PlaintextNames mode.</summary>
    public NameTransform? NameTransform => _nameTransform;

    /// <summary>True if file names are stored unencrypted.</summary>
    public bool PlaintextNames { get; }

    /// <summary>True if directory IVs are all-zero rather than stored in gocryptfs.diriv files.</summary>
    public bool DeterministicNames { get; }

    /// <summary>True if this instance refuses modifications.</summary>
    public bool IsReadOnly { get; }

    /// <summary>Which content encryption algorithm is in use.</summary>
    public AeadBackend Backend => _core.Backend;

    /// <summary>
    /// A copy of the master key. Anyone holding this can decrypt the filesystem without the
    /// password, so treat it accordingly.
    /// </summary>
    public byte[] ExportMasterKey() => (byte[])_masterKey.Clone();

    // ---- opening and creating ---------------------------------------------

    /// <summary>Opens an existing encrypted directory with a password.</summary>
    public static CryptFs Open(string cipherDir, string password) => Open(cipherDir, new CryptFsOpenOptions { Password = password });

    /// <summary>Opens an existing encrypted directory.</summary>
    public static CryptFs Open(string cipherDir, CryptFsOpenOptions options)
    {
        ArgumentNullException.ThrowIfNull(options);
        if (!Directory.Exists(Path.GetFullPath(cipherDir)))
            throw new CryptFsException($"{Path.GetFullPath(cipherDir)} is not a directory");
        return Open(new LocalFileStore(cipherDir), options, ownsStore: true);
    }

    /// <summary>
    /// Opens an existing encrypted directory held on an arbitrary store, which is how a vault
    /// on a remote host is reached.
    /// </summary>
    /// <param name="store">The storage holding the ciphertext, rooted at the vault.</param>
    /// <param name="options">How to unlock it.</param>
    /// <param name="ownsStore">Dispose <paramref name="store"/> along with the filesystem.</param>
    public static CryptFs Open(IFileStore store, CryptFsOpenOptions options, bool ownsStore = false)
    {
        ArgumentNullException.ThrowIfNull(store);
        ArgumentNullException.ThrowIfNull(options);
        if (!store.DirectoryExists("")) throw new CryptFsException($"{store.Describe()} is not a directory");

        string configPath = options.ConfigPath ?? ConfigFile.DefaultName;
        ConfigFile? config = store.FileExists(configPath) ? ConfigFile.Load(store, configPath) : null;

        if (config is null && options.MasterKey is null)
            throw new CryptFsConfigException($"{store.Describe(configPath)} not found. Pass a master key to open a filesystem without a config file.");

        byte[] masterKey;
        bool plaintextNames, deterministicNames, hkdf, raw64, longNames;
        byte longNameMax;
        AeadBackend backend;

        if (config is not null)
        {
            if (options.MasterKey is null && config.IsFeatureFlagSet(FeatureFlag.FIDO2))
            {
                throw new CryptFsConfigException(
                    "the master key of this filesystem is protected by a FIDO2 token, which this library cannot talk to. "
                    + "Open it with an explicit master key instead.");
            }

            masterKey = options.MasterKey is not null
                ? ValidateMasterKey(options.MasterKey)
                : config.DecryptMasterKey(options.GetPasswordBytes());

            plaintextNames = config.IsFeatureFlagSet(FeatureFlag.PlaintextNames);
            // A filesystem with EME names but no DirIV file uses deterministic (all-zero) IVs.
            deterministicNames = !plaintextNames && !config.IsFeatureFlagSet(FeatureFlag.DirIV);
            hkdf = config.IsFeatureFlagSet(FeatureFlag.HKDF);
            raw64 = config.IsFeatureFlagSet(FeatureFlag.Raw64);
            longNames = config.IsFeatureFlagSet(FeatureFlag.LongNames);
            longNameMax = config.LongNameMax;
            backend = config.ContentEncryption();
        }
        else
        {
            CryptFsFormatOptions f = options.Format;
            masterKey = ValidateMasterKey(options.MasterKey!);
            plaintextNames = f.PlaintextNames;
            deterministicNames = f.DeterministicNames;
            hkdf = f.Hkdf;
            raw64 = f.Raw64;
            longNames = f.LongNames;
            longNameMax = f.LongNameMax;
            backend = f.XChaCha20Poly1305 ? AeadBackend.XChaCha20Poly1305
                : f.AesSiv ? AeadBackend.AesSiv512
                : AeadBackend.AesGcm256;
        }

        int ivBits = backend == AeadBackend.XChaCha20Poly1305 ? XChaCha20Poly1305Cipher.NonceLen * 8 : ContentEnc.DefaultIvBits;
        var core = CryptoCore.Create(masterKey, backend, ivBits, hkdf);
        var contentEnc = new ContentEnc(core);
        NameTransform? nt = plaintextNames ? null
            : new NameTransform(core.EmeCipher, longNames, longNameMax, raw64, deterministicNames);

        return new CryptFs(store, ownsStore, config, core, contentEnc, nt, plaintextNames, deterministicNames, masterKey, options.ReadOnly);
    }

    /// <summary>
    /// Initialises a new encrypted directory: writes gocryptfs.conf and the root gocryptfs.diriv,
    /// then returns the filesystem, opened and ready to use.
    /// </summary>
    public static CryptFs Create(string cipherDir, CryptFsInitOptions options)
    {
        ArgumentNullException.ThrowIfNull(options);
        Directory.CreateDirectory(Path.GetFullPath(cipherDir));
        return Create(new LocalFileStore(cipherDir), options, ownsStore: true);
    }

    /// <summary>
    /// Initialises a new encrypted directory on an arbitrary store. The store's root must
    /// already exist.
    /// </summary>
    public static CryptFs Create(IFileStore store, CryptFsInitOptions options, bool ownsStore = false)
    {
        ArgumentNullException.ThrowIfNull(store);
        ArgumentNullException.ThrowIfNull(options);
        store.CreateDirectory("");

        string configPath = ConfigFile.DefaultName;
        if (store.FileExists(configPath)) throw new CryptFsException($"{store.Describe(configPath)} already exists");
        if (!options.AllowNonEmpty && store.EnumerateEntries("").Any())
            throw new CryptFsException($"{store.Describe()} is not empty. Set AllowNonEmpty to initialise anyway.");

        byte[] password = options.GetPasswordBytes();
        if (password.Length == 0) throw new CryptFsPasswordException("password is empty");

        (ConfigFile config, byte[] masterKey) = ConfigFile.Create(new ConfigFile.CreateArgs
        {
            FileName = configPath,
            Store = store,
            Password = password,
            PlaintextNames = options.PlaintextNames,
            DeterministicNames = options.DeterministicNames,
            AesSiv = options.AesSiv,
            XChaCha20Poly1305 = options.XChaCha20Poly1305,
            LogN = options.ScryptLogN,
            LongNameMax = options.LongNameMax,
            MasterKey = options.MasterKey,
        });

        // The root directory needs its IV file, unless names are plaintext or deterministic.
        if (!options.PlaintextNames && !options.DeterministicNames)
        {
            DirIv.Write(store, "", deterministicNames: false);
        }

        return Open(store, new CryptFsOpenOptions { MasterKey = masterKey, ConfigPath = configPath }, ownsStore);
    }

    private static byte[] ValidateMasterKey(byte[] key)
    {
        if (key.Length != CryptoCore.KeyLen)
            throw new CryptFsException($"master key has length {key.Length} but we require length {CryptoCore.KeyLen}");
        return (byte[])key.Clone();
    }

    /// <summary>
    /// Re-wraps the master key with a new password and rewrites gocryptfs.conf atomically.
    /// </summary>
    public void ChangePassword(string newPassword, int? scryptLogN = null)
    {
        ThrowIfReadOnly();
        if (Config is null) throw new CryptFsException("this filesystem has no config file, so it has no password");
        if (string.IsNullOrEmpty(newPassword)) throw new CryptFsPasswordException("password is empty");

        Config.EncryptKey(_masterKey, Encoding.UTF8.GetBytes(newPassword), scryptLogN ?? Config.ScryptObject.LogN);
        Config.WriteFile();
    }

    // ---- path translation --------------------------------------------------

    /// <summary>Splits a plaintext path into components, rejecting "." and "..".</summary>
    private static string[] SplitPath(string plainPath) => StorePath.Split(plainPath);

    /// <summary>The directory IV of an encrypted directory, cached per store path.</summary>
    private byte[] GetDirIv(string cipherDirPath)
    {
        if (_dirIvCache.TryGetValue(cipherDirPath, out byte[]? cached)) return cached;
        byte[] iv = DirIv.Read(_store, cipherDirPath, DeterministicNames);
        _dirIvCache[cipherDirPath] = iv;
        return iv;
    }

    /// <summary>
    /// Translates a plaintext path to the corresponding path relative to <see cref="CipherDir"/>.
    /// Over-long names come back hashed, exactly as they appear on disk.
    /// </summary>
    public string EncryptPath(string plainPath)
    {
        string[] parts = SplitPath(plainPath);
        if (PlaintextNames) return string.Join('/', parts);

        string rel = string.Empty;
        foreach (string part in parts)
        {
            byte[] iv = GetDirIv(rel);
            rel = StorePath.Combine(rel, _nameTransform!.EncryptAndHashName(part, iv));
        }
        return rel;
    }

    /// <summary>The store's own name for the ciphertext behind a plaintext path.</summary>
    public string CipherPath(string plainPath) => _store.Describe(EncryptPath(plainPath));

    /// <summary>
    /// Translates a path relative to <see cref="CipherDir"/> back to its plaintext form by walking
    /// the directory tree. Returns null if some component cannot be resolved.
    /// </summary>
    public string? DecryptPath(string cipherRelPath)
    {
        string[] parts = cipherRelPath.Split(['/', '\\'], StringSplitOptions.RemoveEmptyEntries);
        if (PlaintextNames) return string.Join('/', parts);

        var plain = new List<string>();
        string parentPlain = string.Empty;
        foreach (string cName in parts)
        {
            string? match = null;
            foreach (CryptFsEntry entry in ListDirectory(parentPlain))
            {
                if (string.Equals(entry.CipherName, cName, StringComparison.Ordinal))
                {
                    match = entry.Name;
                    break;
                }
            }
            if (match is null) return null;
            plain.Add(match);
            parentPlain = string.Join('/', plain);
        }
        return parentPlain;
    }

    /// <summary>
    /// Resolves the parent directory and encrypted child name of a plaintext path, and tells the
    /// caller the full (unhashed) encrypted name when the name is long.
    /// </summary>
    private (string ParentCipherDir, string CipherName, string? FullCipherName) ResolveChild(string plainPath)
    {
        string[] parts = SplitPath(plainPath);
        if (parts.Length == 0) throw new CryptFsException("path refers to the filesystem root");

        string parentPlain = string.Join('/', parts[..^1]);
        string parentCipherDir = EncryptPath(parentPlain);
        string childPlain = parts[^1];

        if (PlaintextNames) return (parentCipherDir, childPlain, null);

        byte[] iv = GetDirIv(parentCipherDir);
        string cName = _nameTransform!.EncryptName(childPlain, iv);
        if (cName.Length > _nameTransform.LongNameMax)
        {
            return (parentCipherDir, _nameTransform.HashLongName(cName), cName);
        }
        return (parentCipherDir, cName, null);
    }

    // ---- directory listing -------------------------------------------------

    /// <summary>Lists the entries of a plaintext directory.</summary>
    public IReadOnlyList<CryptFsEntry> ListDirectory(string plainDir) => ListDirectory(plainDir, out _);

    /// <summary>
    /// Lists the entries of a plaintext directory, also reporting entries whose names could not
    /// be decrypted rather than throwing on them.
    /// </summary>
    public IReadOnlyList<CryptFsEntry> ListDirectory(string plainDir, out IReadOnlyList<CryptFsBadEntry> badEntries)
    {
        string cipherDir = EncryptPath(plainDir);
        if (!_store.DirectoryExists(cipherDir)) throw new DirectoryNotFoundException($"{plainDir} does not exist");

        bool isRoot = SplitPath(plainDir).Length == 0;
        byte[]? iv = PlaintextNames ? null : GetDirIv(cipherDir);

        var result = new List<CryptFsEntry>();
        var bad = new List<CryptFsBadEntry>();

        foreach (StoreEntry storeEntry in _store.EnumerateEntries(cipherDir))
        {
            string cName = storeEntry.Name;

            if (!PlaintextNames && cName == DirIv.FileName) continue;
            if (isRoot && cName == ConfigFile.DefaultName) continue;
            if (isRoot && cName == ConfigFile.DefaultName + ".tmp") continue;

            string plainName;
            bool isLongName = false;
            if (PlaintextNames)
            {
                plainName = cName;
            }
            else
            {
                switch (LongNames.Classify(cName))
                {
                    case LongNameType.NameFile:
                        continue; // listed via its content file
                    case LongNameType.Content:
                    {
                        isLongName = true;
                        string encryptedName;
                        try
                        {
                            encryptedName = LongNames.Read(_store, cipherDir, cName);
                        }
                        catch (CryptFsException e)
                        {
                            bad.Add(new CryptFsBadEntry(cName, e.Message));
                            continue;
                        }
                        if (!_nameTransform!.TryDecryptName(encryptedName, iv, out string? decoded))
                        {
                            bad.Add(new CryptFsBadEntry(cName, "could not decrypt long name"));
                            continue;
                        }
                        plainName = decoded!;
                        break;
                    }
                    default:
                    {
                        if (!_nameTransform!.TryDecryptName(cName, iv, out string? decoded))
                        {
                            bad.Add(new CryptFsBadEntry(cName, "could not decrypt name"));
                            continue;
                        }
                        plainName = decoded!;
                        break;
                    }
                }
            }

            result.Add(DescribeEntry(storeEntry, plainName, isLongName));
        }

        badEntries = bad;
        result.Sort((a, b) => string.CompareOrdinal(a.Name, b.Name));
        return result;
    }

    private CryptFsEntry DescribeEntry(StoreEntry entry, string plainName, bool isLongName)
    {
        CryptFsEntryType type = entry.IsSymlink ? CryptFsEntryType.Symlink
            : entry.IsDirectory ? CryptFsEntryType.Directory
            : CryptFsEntryType.File;
        long length = type == CryptFsEntryType.File ? (long)ContentEnc.CipherSizeToPlainSize((ulong)entry.Length) : 0;
        return new CryptFsEntry(plainName, entry.Name, type, length, entry.LastWriteTimeUtc, isLongName);
    }

    /// <summary>Enumerates every file, directory and symlink under a plaintext path, depth first.</summary>
    public IEnumerable<(string Path, CryptFsEntry Entry)> Walk(string plainDir = "")
    {
        foreach (CryptFsEntry entry in ListDirectory(plainDir))
        {
            string childPath = plainDir.Length == 0 ? entry.Name : plainDir + "/" + entry.Name;
            yield return (childPath, entry);
            if (entry.Type == CryptFsEntryType.Directory)
            {
                foreach (var nested in Walk(childPath)) yield return nested;
            }
        }
    }

    // ---- existence checks --------------------------------------------------

    /// <summary>True if a plaintext path names an existing file.</summary>
    public bool FileExists(string plainPath)
    {
        try { return _store.FileExists(EncryptPath(plainPath)); }
        catch (CryptFsException) { return false; }
    }

    /// <summary>True if a plaintext path names an existing directory.</summary>
    public bool DirectoryExists(string plainPath)
    {
        try { return _store.DirectoryExists(EncryptPath(plainPath)); }
        catch (CryptFsException) { return false; }
    }

    // ---- file content ------------------------------------------------------

    /// <summary>Opens a file for reading its plaintext.</summary>
    public CryptFileStream OpenRead(string plainPath)
    {
        string path = EncryptPath(plainPath);
        if (!_store.FileExists(path)) throw new FileNotFoundException($"{plainPath} does not exist", plainPath);
        return new CryptFileStream(_store.OpenFile(path, StoreFileMode.Open, writable: false), ContentEnc, writable: false);
    }

    /// <summary>Creates or truncates a file and opens it for writing.</summary>
    public CryptFileStream OpenWrite(string plainPath)
    {
        ThrowIfReadOnly();
        (string parentCipherDir, string cName, string? fullCName) = ResolveChild(plainPath);
        if (!_store.DirectoryExists(parentCipherDir)) throw new DirectoryNotFoundException($"parent of {plainPath} does not exist");

        string path = StorePath.Combine(parentCipherDir, cName);
        bool creating = !_store.FileExists(path);
        if (creating && fullCName is not null) LongNames.Write(_store, parentCipherDir, cName, fullCName);

        IStoreFile backing;
        try
        {
            backing = _store.OpenFile(path, StoreFileMode.Create, writable: true);
        }
        catch when (creating && fullCName is not null)
        {
            LongNames.Delete(_store, parentCipherDir, cName);
            throw;
        }
        return new CryptFileStream(backing, ContentEnc, writable: true);
    }

    /// <summary>Opens an existing file for reading and writing without truncating it.</summary>
    public CryptFileStream OpenReadWrite(string plainPath)
    {
        ThrowIfReadOnly();
        IStoreFile backing = _store.OpenFile(EncryptPath(plainPath), StoreFileMode.OpenOrCreate, writable: true);
        return new CryptFileStream(backing, ContentEnc, writable: true);
    }

    /// <summary>Reads a whole file.</summary>
    public byte[] ReadAllBytes(string plainPath)
    {
        using CryptFileStream stream = OpenRead(plainPath);
        var buffer = new byte[stream.Length];
        int total = 0;
        while (total < buffer.Length)
        {
            int n = stream.Read(buffer.AsSpan(total));
            if (n == 0) break;
            total += n;
        }
        return total == buffer.Length ? buffer : buffer[..total];
    }

    /// <summary>Reads a whole file as UTF-8 text.</summary>
    public string ReadAllText(string plainPath) => Encoding.UTF8.GetString(ReadAllBytes(plainPath));

    /// <summary>Creates or replaces a file with the given content.</summary>
    public void WriteAllBytes(string plainPath, ReadOnlySpan<byte> data)
    {
        using CryptFileStream stream = OpenWrite(plainPath);
        stream.Write(data);
    }

    /// <summary>Creates or replaces a file with the given UTF-8 text.</summary>
    public void WriteAllText(string plainPath, string text) => WriteAllBytes(plainPath, Encoding.UTF8.GetBytes(text));

    // ---- directories -------------------------------------------------------

    /// <summary>Creates a directory, including any missing parents, and its gocryptfs.diriv.</summary>
    public void CreateDirectory(string plainPath)
    {
        ThrowIfReadOnly();
        string[] parts = SplitPath(plainPath);
        string soFar = string.Empty;
        foreach (string part in parts)
        {
            soFar = soFar.Length == 0 ? part : soFar + "/" + part;
            CreateSingleDirectory(soFar);
        }
    }

    private void CreateSingleDirectory(string plainPath)
    {
        (string parentCipherDir, string cName, string? fullCName) = ResolveChild(plainPath);
        string path = StorePath.Combine(parentCipherDir, cName);
        if (_store.DirectoryExists(path)) return;

        if (fullCName is not null) LongNames.Write(_store, parentCipherDir, cName, fullCName);
        try
        {
            _store.CreateDirectory(path);
            if (!PlaintextNames) DirIv.Write(_store, path, DeterministicNames);
        }
        catch
        {
            // Roll back: a directory without its IV file would be inconsistent.
            try { _store.DeleteDirectory(path, recursive: true); } catch { /* best effort */ }
            if (fullCName is not null) LongNames.Delete(_store, parentCipherDir, cName);
            throw;
        }
    }

    /// <summary>Deletes a file or symlink, including its long-name file if it has one.</summary>
    public void DeleteFile(string plainPath)
    {
        ThrowIfReadOnly();
        (string parentCipherDir, string cName, _) = ResolveChild(plainPath);
        string path = StorePath.Combine(parentCipherDir, cName);
        _store.DeleteFile(path);
        if (!PlaintextNames && LongNames.IsLongContent(cName)) LongNames.Delete(_store, parentCipherDir, cName);
        _dirIvCache.Remove(path);
    }

    /// <summary>Deletes a directory. It must be empty unless <paramref name="recursive"/> is set.</summary>
    public void DeleteDirectory(string plainPath, bool recursive = false)
    {
        ThrowIfReadOnly();
        (string parentCipherDir, string cName, _) = ResolveChild(plainPath);
        string path = StorePath.Combine(parentCipherDir, cName);
        if (!_store.DirectoryExists(path)) throw new DirectoryNotFoundException($"{plainPath} does not exist");

        if (!recursive)
        {
            // The IV file does not count as content.
            IReadOnlyList<CryptFsEntry> entries = ListDirectory(plainPath);
            if (entries.Count > 0) throw new IOException($"{plainPath} is not empty");
        }

        _store.DeleteDirectory(path, recursive: true);
        if (!PlaintextNames && LongNames.IsLongContent(cName)) LongNames.Delete(_store, parentCipherDir, cName);
        ForgetDirIvCache(path);
    }

    /// <summary>Renames or moves a file or directory within the filesystem.</summary>
    public void Move(string fromPlainPath, string toPlainPath)
    {
        ThrowIfReadOnly();
        (string fromParent, string fromName, _) = ResolveChild(fromPlainPath);
        (string toParent, string toName, string? toFullName) = ResolveChild(toPlainPath);

        string fromPath = StorePath.Combine(fromParent, fromName);
        string toPath = StorePath.Combine(toParent, toName);
        StoreEntry? from = _store.Stat(fromPath);
        if (from is null) throw new FileNotFoundException($"{fromPlainPath} does not exist", fromPlainPath);

        if (toFullName is not null)
        {
            LongNames.Delete(_store, toParent, toName);
            LongNames.Write(_store, toParent, toName, toFullName);
        }

        _store.Move(fromPath, toPath, overwrite: !from.IsDirectory);

        if (!PlaintextNames && LongNames.IsLongContent(fromName)) LongNames.Delete(_store, fromParent, fromName);
        ForgetDirIvCache(fromPath);
    }

    private void ForgetDirIvCache(string cipherPathPrefix)
    {
        var stale = _dirIvCache.Keys.Where(k => StorePath.IsUnder(k, cipherPathPrefix)).ToList();
        foreach (string key in stale) _dirIvCache.Remove(key);
    }

    // ---- symlinks ----------------------------------------------------------

    /// <summary>
    /// Reads the target of a symlink. The target is encrypted like a single file content block and
    /// base64-encoded.
    ///
    /// If the entry is a regular file rather than a real symlink, its content is treated as the
    /// encrypted target. That happens when a gocryptfs tree has been copied by a tool that cannot
    /// create symlinks, which is the normal outcome of checking one out with git on Windows.
    /// </summary>
    public string ReadSymlink(string plainPath)
    {
        string path = EncryptPath(plainPath);
        StoreEntry? info = _store.Stat(path);
        if (info is null || info.IsDirectory) throw new FileNotFoundException($"{plainPath} does not exist", plainPath);

        string cTarget = info.LinkTarget ?? Encoding.UTF8.GetString(_store.ReadAllBytes(path)).Trim();
        if (PlaintextNames) return cTarget;
        return DecryptSymlinkTarget(cTarget);
    }

    /// <summary>Creates a symlink whose target is stored encrypted.</summary>
    public void CreateSymlink(string plainPath, string target)
    {
        ThrowIfReadOnly();
        (string parentCipherDir, string cName, string? fullCName) = ResolveChild(plainPath);
        string cTarget = PlaintextNames ? target : EncryptSymlinkTarget(target);

        if (fullCName is not null) LongNames.Write(_store, parentCipherDir, cName, fullCName);
        try
        {
            _store.CreateSymlink(StorePath.Combine(parentCipherDir, cName), cTarget);
        }
        catch
        {
            if (fullCName is not null) LongNames.Delete(_store, parentCipherDir, cName);
            throw;
        }
    }

    /// <summary>Encrypts a symlink target: one content block with block number 0 and no file ID.</summary>
    public string EncryptSymlinkTarget(string target)
    {
        if (target.Length == 0) return string.Empty;
        byte[] cData = ContentEnc.EncryptBlock(Encoding.UTF8.GetBytes(target), 0, null);
        return _nameTransform!.B64EncodeToString(cData);
    }

    /// <summary>Decrypts a symlink target.</summary>
    public string DecryptSymlinkTarget(string cData64)
    {
        if (cData64.Length == 0) return string.Empty;
        byte[] cData = _nameTransform!.B64DecodeString(cData64);
        return Encoding.UTF8.GetString(ContentEnc.DecryptBlock(cData, 0, null));
    }

    // ---- bulk import and export -------------------------------------------

    /// <summary>Progress callback for the bulk operations. Receives the plaintext path.</summary>
    public delegate void ProgressCallback(string plainPath, long bytes);

    /// <summary>
    /// Decrypts a subtree of the vault into an ordinary directory.
    /// </summary>
    /// <param name="destinationDir">Where to write the plaintext.</param>
    /// <param name="plainSubPath">Which subtree to export; the whole vault by default.</param>
    /// <param name="progress">Called once per exported file.</param>
    /// <returns>The number of files written.</returns>
    public int ExportTo(string destinationDir, string plainSubPath = "", ProgressCallback? progress = null)
    {
        Directory.CreateDirectory(destinationDir);
        int count = 0;

        foreach (CryptFsEntry entry in ListDirectory(plainSubPath))
        {
            string childPlain = plainSubPath.Length == 0 ? entry.Name : plainSubPath + "/" + entry.Name;
            string destPath = Path.Combine(destinationDir, entry.Name);

            switch (entry.Type)
            {
                case CryptFsEntryType.Directory:
                    count += ExportTo(destPath, childPlain, progress);
                    break;

                case CryptFsEntryType.Symlink:
                {
                    string target = ReadSymlink(childPlain);
                    try
                    {
                        if (File.Exists(destPath) || Directory.Exists(destPath)) File.Delete(destPath);
                        File.CreateSymbolicLink(destPath, target);
                    }
                    catch (Exception e) when (e is IOException or UnauthorizedAccessException)
                    {
                        // Creating symlinks needs privileges on Windows. Fall back to recording the
                        // target as a text file so no information is lost.
                        File.WriteAllText(destPath + ".symlink", target);
                    }
                    progress?.Invoke(childPlain, 0);
                    count++;
                    break;
                }

                default:
                {
                    using CryptFileStream source = OpenRead(childPlain);
                    using var dest = new FileStream(destPath, FileMode.Create, FileAccess.Write, FileShare.None);
                    source.CopyTo(dest);
                    File.SetLastWriteTimeUtc(destPath, entry.LastWriteTimeUtc);
                    progress?.Invoke(childPlain, entry.Length);
                    count++;
                    break;
                }
            }
        }
        return count;
    }

    /// <summary>
    /// Encrypts an ordinary directory tree into the vault.
    /// </summary>
    /// <param name="sourceDir">The plaintext directory to import.</param>
    /// <param name="plainDestPath">Where inside the vault to put it; the root by default.</param>
    /// <param name="progress">Called once per imported file.</param>
    /// <returns>The number of files written.</returns>
    public int ImportFrom(string sourceDir, string plainDestPath = "", ProgressCallback? progress = null)
    {
        if (!Directory.Exists(sourceDir)) throw new DirectoryNotFoundException($"{sourceDir} does not exist");
        return ImportFrom(new LocalFileStore(sourceDir), "", plainDestPath, progress);
    }

    /// <summary>
    /// Encrypts a tree held on any store into the vault. The source can be another store
    /// entirely, which is how a directory is encrypted in place on a remote host.
    /// </summary>
    /// <param name="source">The store holding the plaintext.</param>
    /// <param name="sourcePath">Which subtree of it to import; all of it by default.</param>
    /// <param name="plainDestPath">Where inside the vault to put it; the root by default.</param>
    /// <param name="progress">Called once per imported file.</param>
    /// <returns>The number of files written.</returns>
    public int ImportFrom(IFileStore source, string sourcePath = "", string plainDestPath = "",
        ProgressCallback? progress = null)
    {
        ThrowIfReadOnly();
        ArgumentNullException.ThrowIfNull(source);
        if (!source.DirectoryExists(sourcePath))
            throw new DirectoryNotFoundException($"{source.Describe(sourcePath)} does not exist");
        if (plainDestPath.Length > 0) CreateDirectory(plainDestPath);

        int count = 0;
        foreach (StoreEntry entry in source.EnumerateEntries(sourcePath).ToList())
        {
            string childSource = StorePath.Combine(sourcePath, entry.Name);
            string childPlain = StorePath.Combine(plainDestPath, entry.Name);

            if (entry.IsSymlink && entry.LinkTarget is not null)
            {
                CreateSymlink(childPlain, entry.LinkTarget);
                progress?.Invoke(childPlain, 0);
                count++;
            }
            else if (entry.IsDirectory)
            {
                CreateDirectory(childPlain);
                count += ImportFrom(source, childSource, childPlain, progress);
            }
            else
            {
                using IStoreFile input = source.OpenFile(childSource, StoreFileMode.Open, writable: false);
                using CryptFileStream dest = OpenWrite(childPlain);
                Copy(input, dest);
                progress?.Invoke(childPlain, entry.Length);
                count++;
            }
        }
        return count;
    }

    /// <summary>Streams a store file into the vault a block at a time.</summary>
    private void Copy(IStoreFile source, CryptFileStream destination)
    {
        // A whole number of plaintext blocks per pass, so every write lands on block boundaries
        // and none of them needs a read-modify-write.
        int chunk = ContentEnc.PlainBlockSize * 16;
        byte[] buffer = System.Buffers.ArrayPool<byte>.Shared.Rent(chunk);
        try
        {
            long offset = 0;
            while (true)
            {
                int got = source.Read(offset, buffer.AsSpan(0, chunk));
                if (got == 0) break;
                destination.WriteAt(offset, buffer.AsSpan(0, got));
                offset += got;
                if (got < chunk) break;
            }
        }
        finally
        {
            System.Buffers.ArrayPool<byte>.Shared.Return(buffer);
        }
    }

    private void ThrowIfReadOnly()
    {
        if (IsReadOnly) throw new CryptFsException("filesystem is opened read-only");
    }

    public void Dispose()
    {
        if (_disposed) return;
        _disposed = true;
        CryptographicOperations.ZeroMemory(_masterKey);
        _core.Dispose();
        if (_ownsStore) _store.Dispose();
    }
}
