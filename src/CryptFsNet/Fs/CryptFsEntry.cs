namespace CryptFsNet.Fs;

/// <summary>What kind of thing a directory entry is.</summary>
public enum CryptFsEntryType
{
    File,
    Directory,
    Symlink,
}

/// <summary>One entry in an encrypted directory, seen from the plaintext side.</summary>
/// <param name="Name">The decrypted name.</param>
/// <param name="CipherName">The name as it appears on disk, hashed if it is a long name.</param>
/// <param name="Type">File, directory or symlink.</param>
/// <param name="Length">Plaintext length in bytes. Zero for directories.</param>
/// <param name="LastWriteTimeUtc">Modification time of the underlying ciphertext file.</param>
/// <param name="IsLongName">True if the on-disk name is a "gocryptfs.longname." hash.</param>
public sealed record CryptFsEntry(
    string Name,
    string CipherName,
    CryptFsEntryType Type,
    long Length,
    DateTime LastWriteTimeUtc,
    bool IsLongName)
{
    /// <summary>True for a directory.</summary>
    public bool IsDirectory => Type == CryptFsEntryType.Directory;
}

/// <summary>
/// A directory entry whose name could not be decrypted. gocryptfs reports these with a
/// " GOCRYPTFS_BAD_NAME" suffix when the -badname option is used; here they are surfaced
/// separately so a caller can decide what to do.
/// </summary>
/// <param name="CipherName">The undecryptable name as it appears on disk.</param>
/// <param name="Reason">Why decryption failed.</param>
public sealed record CryptFsBadEntry(string CipherName, string Reason);
