namespace CryptFsNet.Names;

/// <summary>What kind of long-name file a directory entry is.</summary>
public enum LongNameType
{
    /// <summary>An ordinary short name, e.g. "i1bpTaVLZq7sRNA9mL_2Ig==".</summary>
    None,
    /// <summary>The file holding the content, e.g. "gocryptfs.longname.URrM8k...".</summary>
    Content,
    /// <summary>The file holding the full encrypted name, e.g. "gocryptfs.longname.URrM8k....name".</summary>
    NameFile,
}

/// <summary>
/// Long file name support. A name whose encrypted form exceeds the limit is stored as two files:
/// the content under "gocryptfs.longname.[hash]", and the full encrypted name under
/// "gocryptfs.longname.[hash].name".
/// </summary>
public static class LongNames
{
    /// <summary>Prefix of both long-name files.</summary>
    public const string Prefix = "gocryptfs.longname.";

    /// <summary>Suffix of the file that stores the encrypted name.</summary>
    public const string Suffix = ".name";

    /// <summary>
    /// A 255-byte name padded to 256 and base64-encoded takes 344 characters; anything larger in a
    /// ".name" file is corrupt.
    /// </summary>
    public const int MaxNameFileSize = 344;

    /// <summary>Classifies a directory entry name. No I/O.</summary>
    public static LongNameType Classify(string cName)
    {
        if (!cName.StartsWith(Prefix, StringComparison.Ordinal)) return LongNameType.None;
        return cName.EndsWith(Suffix, StringComparison.Ordinal) ? LongNameType.NameFile : LongNameType.Content;
    }

    /// <summary>True if the entry is the content file of a long name.</summary>
    public static bool IsLongContent(string cName) => Classify(cName) == LongNameType.Content;

    /// <summary>Strips the ".name" suffix, yielding the corresponding content file name.</summary>
    public static string RemoveSuffix(string cName) => cName[..^Suffix.Length];

    /// <summary>Reads the full encrypted name stored in "hashName.name".</summary>
    public static string Read(string dirPath, string hashName)
    {
        string path = Path.Combine(dirPath, hashName + Suffix);
        var info = new FileInfo(path);
        if (!info.Exists) throw new CryptFsFormatException($"ReadLongName: {path} does not exist");
        if (info.Length == 0) throw new CryptFsFormatException($"ReadLongName: {path} is empty");
        if (info.Length > MaxNameFileSize) throw new CryptFsFormatException($"ReadLongName: size={info.Length} > limit={MaxNameFileSize}");
        return File.ReadAllText(path, System.Text.Encoding.UTF8);
    }

    /// <summary>Writes the encrypted name into "hashName.name".</summary>
    public static void Write(string dirPath, string hashName, string encryptedName)
    {
        string path = Path.Combine(dirPath, hashName + Suffix);
        using var fs = new FileStream(path, FileMode.CreateNew, FileAccess.Write, FileShare.None);
        fs.Write(System.Text.Encoding.UTF8.GetBytes(encryptedName));
    }

    /// <summary>Deletes "hashName.name" if it exists.</summary>
    public static void Delete(string dirPath, string hashName)
    {
        string path = Path.Combine(dirPath, hashName + Suffix);
        if (File.Exists(path)) File.Delete(path);
    }
}
