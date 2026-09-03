using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Text;
using CryptFsNet.Names;

namespace CryptFsNet;

/// <summary>What a path-derived IV will be used for. Mixed into the derivation.</summary>
public enum IvPurpose
{
    DirIv,
    FileId,
    SymlinkIv,
    Block0Iv,
    XattrIv,
}

/// <summary>
/// Derives IVs deterministically from an encrypted path. gocryptfs uses this in reverse mode,
/// where nothing can be stored alongside the data, and for deterministic-names filesystems.
/// Port of gocryptfs's <c>internal/pathiv</c>.
/// </summary>
public static class PathIv
{
    private static string PurposeString(IvPurpose purpose) => purpose switch
    {
        IvPurpose.DirIv => "DIRIV",
        IvPurpose.FileId => "FILEID",
        IvPurpose.SymlinkIv => "SYMLINKIV",
        IvPurpose.Block0Iv => "BLOCK0IV",
        IvPurpose.XattrIv => "XATTRIV",
        _ => throw new ArgumentOutOfRangeException(nameof(purpose)),
    };

    /// <summary>Derives an IV from an encrypted path by hashing it with SHA-256.</summary>
    public static byte[] Derive(string path, IvPurpose purpose)
    {
        // A null byte is the separator because it cannot occur in a path.
        byte[] extended = Encoding.UTF8.GetBytes(path + "\0" + PurposeString(purpose));
        byte[] hash = SHA256.HashData(extended);
        return hash[..DirIv.Length];
    }

    /// <summary>Both IVs needed to create a file in reverse mode.</summary>
    public readonly record struct FileIvs(byte[] Id, byte[] Block0Iv);

    /// <summary>Derives the file ID and the block-0 IV for a path.</summary>
    public static FileIvs DeriveFile(string path) =>
        new(Derive(path, IvPurpose.FileId), Derive(path, IvPurpose.Block0Iv));

    /// <summary>
    /// The IV of block <paramref name="blockNo"/>, derived by adding the block number to the low
    /// half of the block-0 IV.
    /// </summary>
    public static byte[] BlockIv(ReadOnlySpan<byte> block0Iv, ulong blockNo)
    {
        byte[] iv = block0Iv.ToArray();
        Span<byte> lowBytes = iv.AsSpan(8);
        ulong low = BinaryPrimitives.ReadUInt64BigEndian(lowBytes);
        BinaryPrimitives.WriteUInt64BigEndian(lowBytes, unchecked(low + blockNo));
        return iv;
    }
}
