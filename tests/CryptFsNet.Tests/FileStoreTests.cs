using System.Text;
using CryptFsNet;
using CryptFsNet.Fs;
using CryptFsNet.Storage;
using Xunit;

namespace CryptFsNet.Tests;

/// <summary>
/// A store that is not the local file system, so the storage abstraction is exercised by
/// something with no <see cref="System.IO"/> underneath it at all. It is also the smallest
/// worked example of what a store has to provide.
/// </summary>
public sealed class MemoryFileStore : IFileStore
{
    private readonly Dictionary<string, MemoryFile> _files = new(StringComparer.Ordinal);
    private readonly HashSet<string> _directories = new(StringComparer.Ordinal) { "" };

    /// <summary>How many times a file has been opened, so tests can count round trips.</summary>
    public int Opens { get; private set; }

    /// <summary>Bytes read and written through the store.</summary>
    public long BytesRead { get; private set; }

    public long BytesWritten { get; private set; }

    /// <summary>Individual read and write calls, which is what a remote store would pay for.</summary>
    public int Reads { get; private set; }

    public int Writes { get; private set; }

    public string Describe(string path = "") => path.Length == 0 ? "memory:/" : "memory:/" + path;

    public StoreEntry? Stat(string path)
    {
        if (_directories.Contains(path))
            return new StoreEntry(StorePath.GetFileName(path), true, false, 0, DateTime.UnixEpoch);
        return _files.TryGetValue(path, out MemoryFile? file)
            ? new StoreEntry(StorePath.GetFileName(path), false, file.LinkTarget is not null, file.Length,
                file.LastWriteTimeUtc, file.LinkTarget)
            : null;
    }

    public IEnumerable<StoreEntry> EnumerateEntries(string path)
    {
        if (!_directories.Contains(path)) throw new DirectoryNotFoundException(Describe(path));

        foreach (string child in Children(path))
        {
            StoreEntry? entry = Stat(child);
            if (entry is not null) yield return entry;
        }
    }

    private IEnumerable<string> Children(string path)
    {
        string prefix = path.Length == 0 ? "" : path + "/";
        return _files.Keys.Concat(_directories)
            .Where(key => key.Length > prefix.Length
                          && key.StartsWith(prefix, StringComparison.Ordinal)
                          && !key.AsSpan(prefix.Length).Contains('/'))
            .ToList();
    }

    public void CreateDirectory(string path)
    {
        for (string current = path; current.Length > 0; current = StorePath.GetDirectoryName(current))
            _directories.Add(current);
    }

    public void DeleteFile(string path) => _files.Remove(path);

    public void DeleteDirectory(string path, bool recursive)
    {
        if (recursive)
        {
            foreach (string key in _files.Keys.Where(k => StorePath.IsUnder(k, path)).ToList()) _files.Remove(key);
            foreach (string key in _directories.Where(k => StorePath.IsUnder(k, path)).ToList()) _directories.Remove(key);
        }
        _directories.Remove(path);
    }

    public void Move(string fromPath, string toPath, bool overwrite)
    {
        if (_directories.Contains(fromPath))
        {
            foreach (string key in _files.Keys.Where(k => StorePath.IsUnder(k, fromPath)).ToList())
            {
                _files[toPath + key[fromPath.Length..]] = _files[key];
                _files.Remove(key);
            }
            foreach (string key in _directories.Where(k => StorePath.IsUnder(k, fromPath)).ToList())
            {
                _directories.Add(toPath + key[fromPath.Length..]);
                _directories.Remove(key);
            }
            return;
        }

        if (!_files.TryGetValue(fromPath, out MemoryFile? file)) throw new FileNotFoundException(Describe(fromPath));
        if (_files.ContainsKey(toPath) && !overwrite) throw new IOException($"{Describe(toPath)} exists");
        _files[toPath] = file;
        _files.Remove(fromPath);
    }

    public void SetLastWriteTimeUtc(string path, DateTime value)
    {
        if (_files.TryGetValue(path, out MemoryFile? file)) file.LastWriteTimeUtc = value;
    }

    public void CreateSymlink(string path, string target) =>
        _files[path] = new MemoryFile(this) { LinkTarget = target };

    public IStoreFile OpenFile(string path, StoreFileMode mode, bool writable)
    {
        Opens++;
        bool exists = _files.TryGetValue(path, out MemoryFile? file);

        switch (mode)
        {
            case StoreFileMode.Open when !exists:
                throw new FileNotFoundException(Describe(path));
            case StoreFileMode.CreateNew when exists:
                throw new IOException($"{Describe(path)} already exists");
            case StoreFileMode.Create:
            case StoreFileMode.CreateNew:
                file = new MemoryFile(this);
                _files[path] = file;
                break;
            case StoreFileMode.OpenOrCreate when !exists:
                file = new MemoryFile(this);
                _files[path] = file;
                break;
        }

        return new MemoryHandle(file!);
    }

    public void Dispose()
    {
    }

    private sealed class MemoryFile(MemoryFileStore owner)
    {
        public readonly MemoryFileStore Owner = owner;
        public byte[] Data = [];
        public string? LinkTarget;
        public DateTime LastWriteTimeUtc = DateTime.UnixEpoch;
        public long Length => LinkTarget is not null ? LinkTarget.Length : Data.Length;
    }

    private sealed class MemoryHandle(MemoryFile file) : IStoreFile
    {
        public long Length => file.Data.Length;

        public void SetLength(long value)
        {
            var resized = new byte[value];
            file.Data.AsSpan(0, (int)Math.Min(value, file.Data.Length)).CopyTo(resized);
            file.Data = resized;
        }

        public int Read(long offset, Span<byte> buffer)
        {
            file.Owner.Reads++;
            if (offset >= file.Data.Length) return 0;
            int n = (int)Math.Min(buffer.Length, file.Data.Length - offset);
            file.Data.AsSpan((int)offset, n).CopyTo(buffer);
            file.Owner.BytesRead += n;
            return n;
        }

        public void Write(long offset, ReadOnlySpan<byte> data)
        {
            file.Owner.Writes++;
            file.Owner.BytesWritten += data.Length;
            if (offset + data.Length > file.Data.Length) SetLength(offset + data.Length);
            data.CopyTo(file.Data.AsSpan((int)offset));
        }

        public void Flush()
        {
        }

        public void SetLastWriteTimeUtc(DateTime value) => file.LastWriteTimeUtc = value;

        public void Dispose()
        {
        }
    }
}

public class FileStoreTests
{
    private static CryptFs CreateInMemory(MemoryFileStore store, bool plaintextNames = false) =>
        CryptFs.Create(store, new CryptFsInitOptions
        {
            Password = "hunter2",
            ScryptLogN = 10,
            PlaintextNames = plaintextNames,
        });

    [Fact]
    public void A_vault_works_on_a_store_that_is_not_the_local_file_system()
    {
        var store = new MemoryFileStore();

        using (CryptFs fs = CreateInMemory(store))
        {
            fs.CreateDirectory("notes/deep");
            fs.WriteAllText("notes/deep/todo.md", "- port gocryptfs\n");
            fs.WriteAllBytes("blob.bin", new byte[10_000]);
        }

        using (CryptFs fs = CryptFs.Open(store, new CryptFsOpenOptions { Password = "hunter2" }))
        {
            Assert.Equal("- port gocryptfs\n", fs.ReadAllText("notes/deep/todo.md"));
            Assert.Equal(10_000, fs.ReadAllBytes("blob.bin").Length);
            Assert.Equal(["blob.bin", "notes"], fs.ListDirectory("").Select(e => e.Name));
        }
    }

    [Fact]
    public void Nothing_in_the_store_carries_a_plaintext_name_or_plaintext_content()
    {
        var store = new MemoryFileStore();
        using CryptFs fs = CreateInMemory(store);
        fs.WriteAllText("secret-name.txt", "the quick brown fox");

        foreach (StoreEntry entry in Walk(store, ""))
        {
            Assert.DoesNotContain("secret-name", entry.Name);
            if (entry.IsDirectory) continue;
        }

        Assert.DoesNotContain(
            "the quick brown fox",
            Encoding.UTF8.GetString(store.ReadAllBytes(fs.EncryptPath("secret-name.txt"))));
    }

    private static IEnumerable<StoreEntry> Walk(IFileStore store, string path)
    {
        foreach (StoreEntry entry in store.EnumerateEntries(path).ToList())
        {
            yield return entry;
            if (entry.IsDirectory)
            {
                foreach (StoreEntry nested in Walk(store, StorePath.Combine(path, entry.Name)))
                    yield return nested;
            }
        }
    }

    /// <summary>
    /// The reason the store interface exists: on a remote store every call is a round trip, so a
    /// multi-block read has to be one call rather than one per 4 KiB block.
    /// </summary>
    [Fact]
    public void A_multi_block_read_costs_one_call_to_the_store()
    {
        var store = new MemoryFileStore();
        using CryptFs fs = CreateInMemory(store);

        var payload = new byte[64 * 1024]; // sixteen 4 KiB blocks
        Random.Shared.NextBytes(payload);
        fs.WriteAllBytes("big.bin", payload);

        using CryptFileStream stream = fs.OpenRead("big.bin");
        var buffer = new byte[payload.Length];

        int before = store.Reads;
        int got = stream.ReadAt(0, buffer);
        int reads = store.Reads - before;

        Assert.Equal(payload.Length, got);
        Assert.Equal(payload, buffer);
        Assert.Equal(1, reads);
    }

    /// <summary>The same for writes: sixteen blocks go out in one call, not sixteen.</summary>
    [Fact]
    public void A_multi_block_write_costs_one_call_to_the_store()
    {
        var store = new MemoryFileStore();
        using CryptFs fs = CreateInMemory(store);

        var payload = new byte[64 * 1024];
        Random.Shared.NextBytes(payload);

        using (CryptFileStream stream = fs.OpenWrite("big.bin"))
        {
            int before = store.Writes;
            stream.Write(payload);
            // One write for the file header, one for the whole run of blocks.
            Assert.Equal(2, store.Writes - before);
        }

        Assert.Equal(payload, fs.ReadAllBytes("big.bin"));
    }

    [Fact]
    public void Long_names_and_symlinks_work_on_a_store()
    {
        var store = new MemoryFileStore();
        using CryptFs fs = CreateInMemory(store);

        string longName = new('n', 200);
        fs.WriteAllText(longName, "long");
        fs.CreateSymlink("link", "notes/deep/todo.md");

        Assert.Equal("long", fs.ReadAllText(longName));
        Assert.Equal("notes/deep/todo.md", fs.ReadSymlink("link"));

        CryptFsEntry entry = fs.ListDirectory("").Single(e => e.Name == longName);
        Assert.True(entry.IsLongName);
    }

    [Fact]
    public void Renaming_and_deleting_work_on_a_store()
    {
        var store = new MemoryFileStore();
        using CryptFs fs = CreateInMemory(store);

        fs.CreateDirectory("a/b");
        fs.WriteAllText("a/b/c.txt", "content");

        fs.Move("a/b/c.txt", "a/d.txt");
        Assert.Equal("content", fs.ReadAllText("a/d.txt"));
        Assert.False(fs.FileExists("a/b/c.txt"));

        fs.Move("a/b", "a/moved");
        Assert.True(fs.DirectoryExists("a/moved"));

        fs.DeleteFile("a/d.txt");
        fs.DeleteDirectory("a", recursive: true);
        Assert.Empty(fs.ListDirectory(""));
    }

    /// <summary>
    /// Stat has to work on a file another handle holds exclusively, and must not pay for a
    /// reparse-point query on an entry that is plainly not a link. Reading LinkTarget opens the
    /// file, which both costs a syscall per entry and fails on a file opened without sharing.
    /// </summary>
    [Fact]
    public void Stat_works_on_a_file_that_is_held_open_exclusively()
    {
        string directory = Path.Combine(Path.GetTempPath(), "cryptfsnet-tests", Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(directory);
        try
        {
            var store = new LocalFileStore(directory);
            using (IStoreFile file = store.OpenFile("held.bin", StoreFileMode.Create, writable: true))
            {
                file.Write(0, "content"u8);
                file.Flush();

                StoreEntry? entry = store.Stat("held.bin");
                Assert.NotNull(entry);
                Assert.Equal(7, entry.Length);
                Assert.False(entry.IsDirectory);
                Assert.False(entry.IsSymlink);
                Assert.Null(entry.LinkTarget);

                // The listing has to agree, and for the same reason.
                StoreEntry listed = store.EnumerateEntries("").Single();
                Assert.Equal("held.bin", listed.Name);
                Assert.Equal(7, listed.Length);
                Assert.Null(listed.LinkTarget);
            }
        }
        finally
        {
            Directory.Delete(directory, recursive: true);
        }
    }

    [Fact]
    public void Plaintext_names_work_on_a_store()
    {
        var store = new MemoryFileStore();
        using CryptFs fs = CreateInMemory(store, plaintextNames: true);

        fs.CreateDirectory("visible");
        fs.WriteAllText("visible/name.txt", "hidden content");

        Assert.NotNull(store.Stat("visible/name.txt"));
        Assert.DoesNotContain("hidden content", Encoding.UTF8.GetString(store.ReadAllBytes("visible/name.txt")));
        Assert.Equal("hidden content", fs.ReadAllText("visible/name.txt"));
    }
}
