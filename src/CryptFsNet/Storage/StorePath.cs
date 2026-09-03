namespace CryptFsNet.Storage;

/// <summary>
/// Path arithmetic for store paths: relative to the root, "/" separated, "" for the root.
/// Deliberately not <see cref="System.IO.Path"/>, which would drag in the local separator and
/// the notion of a drive letter.
/// </summary>
public static class StorePath
{
    /// <summary>Joins a directory and a child name.</summary>
    public static string Combine(string directory, string name) =>
        directory.Length == 0 ? name : directory + "/" + name;

    /// <summary>The last component of a path, or "" for the root.</summary>
    public static string GetFileName(string path)
    {
        int slash = path.LastIndexOf('/');
        return slash < 0 ? path : path[(slash + 1)..];
    }

    /// <summary>Everything but the last component, or "" when there is nothing above it.</summary>
    public static string GetDirectoryName(string path)
    {
        int slash = path.LastIndexOf('/');
        return slash < 0 ? "" : path[..slash];
    }

    /// <summary>
    /// Splits a path into components, accepting either separator on the way in and rejecting
    /// the ones that would let a name escape its directory.
    /// </summary>
    public static string[] Split(string path)
    {
        if (string.IsNullOrEmpty(path)) return [];
        string[] parts = path.Split(['/', '\\'], StringSplitOptions.RemoveEmptyEntries);
        foreach (string part in parts)
        {
            if (part is "." or "..") throw new CryptFsException($"path component \"{part}\" is not allowed");
        }
        return parts;
    }

    /// <summary>Puts an arbitrary path into the canonical form, with no leading or trailing slash.</summary>
    public static string Normalize(string path) => string.Join('/', Split(path));

    /// <summary>True if <paramref name="path"/> is <paramref name="prefix"/> or sits under it.</summary>
    public static bool IsUnder(string path, string prefix) =>
        prefix.Length == 0 ||
        string.Equals(path, prefix, StringComparison.Ordinal) ||
        path.StartsWith(prefix + "/", StringComparison.Ordinal);
}
