namespace CryptFsNet.Storage;

/// <summary>
/// One entry in a store directory, carrying the metadata a directory listing already knows.
/// <para>
/// The metadata comes with the name on purpose. A local listing gets it for free, and a remote
/// one gets it in the same round trip, so a caller never has to stat every entry it just listed.
/// </para>
/// </summary>
/// <param name="Name">The entry's own name, with no path in front of it.</param>
/// <param name="IsDirectory">True for a directory.</param>
/// <param name="IsSymlink">True for a symbolic link.</param>
/// <param name="Length">Size in bytes. Zero for directories.</param>
/// <param name="LastWriteTimeUtc">Modification time.</param>
/// <param name="LinkTarget">Where a symlink points, when the store can say without another call.</param>
public sealed record StoreEntry(
    string Name,
    bool IsDirectory,
    bool IsSymlink,
    long Length,
    DateTime LastWriteTimeUtc,
    string? LinkTarget = null);

/// <summary>How <see cref="IFileStore.OpenFile"/> should treat a file that already exists.</summary>
public enum StoreFileMode
{
    /// <summary>Open an existing file; fail if it is not there.</summary>
    Open,
    /// <summary>Open it, creating it first if it is not there.</summary>
    OpenOrCreate,
    /// <summary>Create it, truncating anything already there.</summary>
    Create,
    /// <summary>Create it; fail if it already exists.</summary>
    CreateNew,
}

/// <summary>
/// An open file in a store. Every operation names an absolute offset, because that is what the
/// block-oriented layers above want and it keeps the store free of seek state.
/// </summary>
public interface IStoreFile : IDisposable
{
    /// <summary>The file's size in bytes.</summary>
    long Length { get; }

    /// <summary>Truncates or extends the file.</summary>
    void SetLength(long value);

    /// <summary>
    /// Reads up to <paramref name="buffer"/>.Length bytes at <paramref name="offset"/>.
    /// Returns how many were read, which is short only at end of file.
    /// </summary>
    int Read(long offset, Span<byte> buffer);

    /// <summary>Writes every byte of <paramref name="data"/> at <paramref name="offset"/>.</summary>
    void Write(long offset, ReadOnlySpan<byte> data);

    /// <summary>Pushes anything buffered towards the storage.</summary>
    void Flush();

    /// <summary>
    /// Sets the modification time through this open file rather than by path. Reopening a file
    /// just to stamp it costs an open and a close every time, which is a syscall pair locally
    /// and a round trip remotely.
    /// </summary>
    void SetLastWriteTimeUtc(DateTime value);
}

/// <summary>
/// The storage a vault lives on.
/// <para>
/// Everything above this interface works in plaintext; everything below it moves ciphertext
/// around. Paths are relative to the store's root, "/" separated, with "" naming the root
/// itself — no drive letters, no backslashes, no "." or "..". A store that is really a local
/// directory translates them back to native paths on the way through; one that is really a
/// remote host sends them over the wire.
/// </para>
/// </summary>
public interface IFileStore : IDisposable
{
    /// <summary>
    /// The store's own name for a path, for error messages: a local store gives an absolute
    /// Windows path, a remote one an absolute path on the far side.
    /// </summary>
    string Describe(string path = "");

    /// <summary>Metadata for one path, or null when nothing is there.</summary>
    StoreEntry? Stat(string path);

    /// <summary>Lists a directory. Throws <see cref="DirectoryNotFoundException"/> if it is not one.</summary>
    IEnumerable<StoreEntry> EnumerateEntries(string path);

    /// <summary>Creates a directory. Does nothing if it already exists.</summary>
    void CreateDirectory(string path);

    /// <summary>Deletes a file or symlink. Does nothing if it is already gone.</summary>
    void DeleteFile(string path);

    /// <summary>Deletes a directory, optionally with everything under it.</summary>
    void DeleteDirectory(string path, bool recursive);

    /// <summary>Renames or moves a file or directory.</summary>
    void Move(string fromPath, string toPath, bool overwrite);

    /// <summary>Opens a file for random access.</summary>
    void SetLastWriteTimeUtc(string path, DateTime value);

    /// <summary>Creates a symbolic link holding <paramref name="target"/> verbatim.</summary>
    void CreateSymlink(string path, string target);

    /// <summary>Opens a file for random access.</summary>
    IStoreFile OpenFile(string path, StoreFileMode mode, bool writable);
}

/// <summary>Conveniences every store gets for free.</summary>
public static class FileStoreExtensions
{
    /// <summary>True if the path names an existing file or symlink.</summary>
    public static bool FileExists(this IFileStore store, string path) =>
        store.Stat(path) is { IsDirectory: false };

    /// <summary>True if the path names an existing directory.</summary>
    public static bool DirectoryExists(this IFileStore store, string path) =>
        store.Stat(path) is { IsDirectory: true };

    /// <summary>Reads a whole file.</summary>
    public static byte[] ReadAllBytes(this IFileStore store, string path)
    {
        using IStoreFile file = store.OpenFile(path, StoreFileMode.Open, writable: false);
        var buffer = new byte[file.Length];
        int total = 0;
        while (total < buffer.Length)
        {
            int n = file.Read(total, buffer.AsSpan(total));
            if (n == 0) break;
            total += n;
        }
        return total == buffer.Length ? buffer : buffer[..total];
    }

    /// <summary>Creates a file and writes it in one go.</summary>
    public static void WriteAllBytes(this IFileStore store, string path, ReadOnlySpan<byte> data, bool exclusive = false)
    {
        using IStoreFile file = store.OpenFile(
            path, exclusive ? StoreFileMode.CreateNew : StoreFileMode.Create, writable: true);
        file.Write(0, data);
        file.Flush();
    }
}
