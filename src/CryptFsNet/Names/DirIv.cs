using CryptFsNet.Crypto;
using CryptFsNet.Storage;

namespace CryptFsNet.Names;

/// <summary>
/// The per-directory IV that is used as the EME tweak for the names inside that directory, so
/// that the same name in two directories encrypts differently.
/// </summary>
public static class DirIv
{
    /// <summary>Length of a directory IV; identical to the AES block size.</summary>
    public const int Length = 16;

    /// <summary>Name of the file that stores the directory IV.</summary>
    public const string FileName = "gocryptfs.diriv";

    private static readonly byte[] AllZero = new byte[Length];

    /// <summary>
    /// Reads gocryptfs.diriv from a directory. Returns an all-zero IV when the filesystem uses
    /// deterministic names, which is the mode that has no diriv files at all.
    /// </summary>
    public static byte[] Read(IFileStore store, string dirPath, bool deterministicNames)
    {
        if (deterministicNames) return new byte[Length];

        string path = StorePath.Combine(dirPath, FileName);
        byte[] iv;
        try
        {
            iv = store.ReadAllBytes(path);
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException)
        {
            throw new CryptFsFormatException($"could not read {store.Describe(path)}: {e.Message}");
        }
        if (iv.Length != Length) throw new CryptFsFormatException($"{store.Describe(path)}: wanted {Length} bytes, got {iv.Length}");
        if (iv.AsSpan().SequenceEqual(AllZero)) throw new CryptFsFormatException($"{store.Describe(path)}: diriv is all-zero");
        return iv;
    }

    /// <summary>
    /// Creates a new gocryptfs.diriv with a random IV. A no-op for deterministic names.
    /// The incomplete file is removed if the write fails.
    /// </summary>
    public static void Write(IFileStore store, string dirPath, bool deterministicNames)
    {
        if (deterministicNames) return;

        string path = StorePath.Combine(dirPath, FileName);
        byte[] iv = RandomBytes.Get(Length);
        try
        {
            store.WriteAllBytes(path, iv, exclusive: true);
        }
        catch
        {
            try { store.DeleteFile(path); } catch { /* best effort */ }
            throw;
        }
    }
}
