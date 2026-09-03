namespace CryptFsNet.Tests;

/// <summary>
/// Locates the vendored gocryptfs checkout that supplies the interoperability fixtures.
/// </summary>
internal static class TestPaths
{
    /// <summary>Root of this repository.</summary>
    public static string RepoRoot { get; } = FindRepoRoot();

    /// <summary>The gocryptfs source checkout, or null if it is not present.</summary>
    public static string? GocryptfsRoot
    {
        get
        {
            string candidate = Path.Combine(RepoRoot, "gocryptfs");
            return Directory.Exists(candidate) ? candidate : null;
        }
    }

    /// <summary>gocryptfs/tests/example_filesystems, or null if unavailable.</summary>
    public static string? ExampleFilesystems
    {
        get
        {
            if (GocryptfsRoot is null) return null;
            string candidate = Path.Combine(GocryptfsRoot, "tests", "example_filesystems");
            return Directory.Exists(candidate) ? candidate : null;
        }
    }

    /// <summary>gocryptfs/gocryptfs-xray/xray_tests, or null if unavailable.</summary>
    public static string? XrayTests
    {
        get
        {
            if (GocryptfsRoot is null) return null;
            string candidate = Path.Combine(GocryptfsRoot, "gocryptfs-xray", "xray_tests");
            return Directory.Exists(candidate) ? candidate : null;
        }
    }

    /// <summary>Creates an empty scratch directory that is deleted when the returned handle is disposed.</summary>
    public static TempDir NewTempDir(string prefix = "cryptfsnet")
    {
        string path = Path.Combine(Path.GetTempPath(), $"{prefix}-{Guid.NewGuid():N}");
        Directory.CreateDirectory(path);
        return new TempDir(path);
    }

    private static string FindRepoRoot()
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        while (dir is not null)
        {
            if (File.Exists(Path.Combine(dir.FullName, "CryptFsNet.sln"))
                || File.Exists(Path.Combine(dir.FullName, "global.json")))
            {
                return dir.FullName;
            }
            dir = dir.Parent;
        }
        throw new InvalidOperationException("could not locate the repository root");
    }
}

/// <summary>A scratch directory that removes itself on dispose.</summary>
internal sealed class TempDir(string path) : IDisposable
{
    public string Path { get; } = path;

    public override string ToString() => Path;

    public void Dispose()
    {
        try { if (Directory.Exists(Path)) Directory.Delete(Path, recursive: true); }
        catch { /* scratch data, best effort */ }
    }
}
