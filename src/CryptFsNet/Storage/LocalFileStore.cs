namespace CryptFsNet.Storage;

/// <summary>
/// The store every vault used before there was such a thing as a store: an ordinary directory
/// on the machine running the code.
/// </summary>
public sealed class LocalFileStore : IFileStore
{
    private readonly string _root;

    /// <param name="root">The directory the store is rooted at. Created lazily by the caller.</param>
    public LocalFileStore(string root) => _root = Path.GetFullPath(root);

    /// <summary>The absolute local path of the store's root.</summary>
    public string Root => _root;

    /// <summary>Translates a store path to the native path behind it.</summary>
    public string Native(string path) =>
        path.Length == 0 ? _root : Path.Combine(_root, path.Replace('/', Path.DirectorySeparatorChar));

    public string Describe(string path = "") => Native(path);

    public StoreEntry? Stat(string path)
    {
        string native = Native(path);

        var file = new FileInfo(native);
        if (file.Exists) return Describe(file);

        var directory = new DirectoryInfo(native);
        return directory.Exists ? Describe(directory) : null;
    }

    private static StoreEntry Describe(FileSystemInfo info)
    {
        bool isDirectory = (info.Attributes & FileAttributes.Directory) != 0;
        bool isSymlink = (info.Attributes & FileAttributes.ReparsePoint) != 0;
        long length = !isDirectory && info is FileInfo file ? file.Length : 0;

        // Everything above comes from the directory scan that already happened. LinkTarget does
        // not: reading it opens the file and asks the driver for its reparse data, so it is only
        // touched for an entry that actually is a link. Asking for every entry costs a syscall
        // per stat, and fails outright on a file the caller is holding open exclusively.
        string? linkTarget = isSymlink ? info.LinkTarget : null;

        return new StoreEntry(info.Name, isDirectory, isSymlink, length, info.LastWriteTimeUtc, linkTarget);
    }

    public IEnumerable<StoreEntry> EnumerateEntries(string path)
    {
        var directory = new DirectoryInfo(Native(path));
        if (!directory.Exists) throw new DirectoryNotFoundException($"{Native(path)} does not exist");

        // EnumerateFileSystemInfos carries the metadata the directory scan already read, so this
        // is one pass over the directory rather than a stat per entry.
        foreach (FileSystemInfo info in directory.EnumerateFileSystemInfos())
            yield return Describe(info);
    }

    public void CreateDirectory(string path) => Directory.CreateDirectory(Native(path));

    public void DeleteFile(string path)
    {
        string native = Native(path);
        if (File.Exists(native)) File.Delete(native);
    }

    public void DeleteDirectory(string path, bool recursive)
    {
        string native = Native(path);
        if (Directory.Exists(native)) Directory.Delete(native, recursive);
    }

    public void Move(string fromPath, string toPath, bool overwrite)
    {
        string from = Native(fromPath);
        string to = Native(toPath);

        if (Directory.Exists(from))
        {
            if (overwrite && Directory.Exists(to)) Directory.Delete(to, recursive: true);
            Directory.Move(from, to);
        }
        else
        {
            File.Move(from, to, overwrite);
        }
    }

    public void SetLastWriteTimeUtc(string path, DateTime value)
    {
        string native = Native(path);
        if (Directory.Exists(native)) Directory.SetLastWriteTimeUtc(native, value);
        else File.SetLastWriteTimeUtc(native, value);
    }

    public void CreateSymlink(string path, string target) => File.CreateSymbolicLink(Native(path), target);

    public IStoreFile OpenFile(string path, StoreFileMode mode, bool writable)
    {
        FileMode fileMode = mode switch
        {
            StoreFileMode.Open => FileMode.Open,
            StoreFileMode.OpenOrCreate => FileMode.OpenOrCreate,
            StoreFileMode.Create => FileMode.Create,
            _ => FileMode.CreateNew,
        };

        // A writer takes the file exclusively, a reader lets other readers in: the same sharing
        // the library used before stores existed.
        var stream = new FileStream(
            Native(path), fileMode,
            writable ? FileAccess.ReadWrite : FileAccess.Read,
            writable ? FileShare.None : FileShare.Read);

        return new FileStreamStoreFile(stream);
    }

    public void Dispose()
    {
        // Nothing is held open between calls.
    }
}
