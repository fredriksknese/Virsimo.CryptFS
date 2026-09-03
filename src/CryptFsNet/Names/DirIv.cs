using CryptFsNet.Crypto;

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
    public static byte[] Read(string dirPath, bool deterministicNames)
    {
        if (deterministicNames) return new byte[Length];

        string path = Path.Combine(dirPath, FileName);
        byte[] iv;
        try
        {
            iv = File.ReadAllBytes(path);
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException)
        {
            throw new CryptFsFormatException($"could not read {path}: {e.Message}");
        }
        if (iv.Length != Length) throw new CryptFsFormatException($"{path}: wanted {Length} bytes, got {iv.Length}");
        if (iv.AsSpan().SequenceEqual(AllZero)) throw new CryptFsFormatException($"{path}: diriv is all-zero");
        return iv;
    }

    /// <summary>
    /// Creates a new gocryptfs.diriv with a random IV. A no-op for deterministic names.
    /// The incomplete file is removed if the write fails.
    /// </summary>
    public static void Write(string dirPath, bool deterministicNames)
    {
        if (deterministicNames) return;

        string path = Path.Combine(dirPath, FileName);
        byte[] iv = RandomBytes.Get(Length);
        try
        {
            using var fs = new FileStream(path, FileMode.CreateNew, FileAccess.Write, FileShare.None);
            fs.Write(iv);
            fs.Flush(flushToDisk: true);
        }
        catch
        {
            try { if (File.Exists(path)) File.Delete(path); } catch { /* best effort */ }
            throw;
        }
    }
}
