using System.Buffers.Binary;
using CryptFsNet.Crypto;

namespace CryptFsNet;

/// <summary>
/// Encrypts and decrypts file content, one block at a time. Port of gocryptfs's
/// <c>internal/contentenc</c>.
///
/// A ciphertext block is IV, then the AEAD ciphertext, then the authentication tag. The block
/// number plus the per-file ID are authenticated as associated data, so blocks cannot be
/// reordered within a file or moved between files.
/// </summary>
public sealed class ContentEnc
{
    /// <summary>The default plaintext block size.</summary>
    public const int DefaultPlainBlockSize = 4096;

    /// <summary>
    /// The default IV length in bits. File content always uses 128-bit IVs; only the master key
    /// in gocryptfs.conf used 96 bits, up to gocryptfs v1.2.
    /// </summary>
    public const int DefaultIvBits = 128;

    private readonly CryptoCore _core;
    private readonly int _allZeroBlockLen;

    public ContentEnc(CryptoCore core, int plainBlockSize = DefaultPlainBlockSize)
    {
        if (plainBlockSize <= 0) throw new ArgumentOutOfRangeException(nameof(plainBlockSize));
        _core = core;
        PlainBlockSize = plainBlockSize;
        CipherBlockSize = plainBlockSize + core.IvLen + core.ContentCipher.Overhead;
        _allZeroBlockLen = CipherBlockSize;
    }

    /// <summary>The crypto bundle backing this instance.</summary>
    public CryptoCore Core => _core;

    /// <summary>Plaintext block size, usually 4096 bytes.</summary>
    public int PlainBlockSize { get; }

    /// <summary>Ciphertext block size, usually 4128 bytes.</summary>
    public int CipherBlockSize { get; }

    /// <summary>Per-block overhead: IV plus authentication tag.</summary>
    public int BlockOverhead => CipherBlockSize - PlainBlockSize;

    /// <summary>IV/nonce length in bytes.</summary>
    public int IvLen => _core.IvLen;

    /// <summary>
    /// Concatenates the block number and the file ID into the associated data passed to the AEAD:
    /// the block number as a big-endian uint64, followed by the file ID.
    /// </summary>
    internal static byte[] ConcatAssociatedData(ulong blockNo, byte[]? fileId)
    {
        if (fileId is not null && fileId.Length != FileHeader.IdLen)
            throw new ArgumentException($"wrong fileID length: {fileId.Length}", nameof(fileId));

        var aData = new byte[8 + (fileId?.Length ?? 0)];
        BinaryPrimitives.WriteUInt64BigEndian(aData, blockNo);
        fileId?.CopyTo(aData, 8);
        return aData;
    }

    /// <summary>
    /// Encrypts one plaintext block with a fresh random nonce, returning nonce, ciphertext and tag
    /// concatenated. An empty plaintext produces empty output, matching gocryptfs.
    /// </summary>
    public byte[] EncryptBlock(ReadOnlySpan<byte> plaintext, ulong blockNo, byte[]? fileId)
    {
        Span<byte> nonce = stackalloc byte[_core.IvLen];
        RandomBytes.Fill(nonce);
        return EncryptBlockWithNonce(plaintext, blockNo, fileId, nonce);
    }

    /// <summary>
    /// Encrypts one plaintext block with a caller-supplied nonce. Only safe with deterministic
    /// (SIV) encryption, which is why gocryptfs restricts it to AES-SIV mode.
    /// </summary>
    public byte[] EncryptBlockWithNonce(ReadOnlySpan<byte> plaintext, ulong blockNo, byte[]? fileId, ReadOnlySpan<byte> nonce)
    {
        if (plaintext.IsEmpty) return [];
        if (nonce.Length != _core.IvLen) throw new ArgumentException("wrong nonce length", nameof(nonce));

        byte[] aData = ConcatAssociatedData(blockNo, fileId);
        var output = new byte[_core.IvLen + plaintext.Length + _core.ContentCipher.Overhead];
        nonce.CopyTo(output);
        _core.ContentCipher.Seal(nonce, plaintext, aData, output.AsSpan(_core.IvLen));
        return output;
    }

    /// <summary>
    /// Decrypts and authenticates one ciphertext block.
    ///
    /// A full-sized block of all-zero bytes decrypts to an all-zero plaintext block: that is how
    /// file holes are passed through.
    /// </summary>
    public byte[] DecryptBlock(ReadOnlySpan<byte> ciphertext, ulong blockNo, byte[]? fileId)
    {
        if (ciphertext.IsEmpty) return [];

        if (ciphertext.Length == _allZeroBlockLen && !ciphertext.ContainsAnyExcept((byte)0))
        {
            // File hole.
            return new byte[PlainBlockSize];
        }

        if (ciphertext.Length < _core.IvLen + _core.ContentCipher.Overhead)
            throw new CryptFsFormatException($"block is too short: {ciphertext.Length} bytes");

        ReadOnlySpan<byte> nonce = ciphertext[.._core.IvLen];
        if (!nonce.ContainsAnyExcept((byte)0))
        {
            // Seen in the wild on tmpfs, see gocryptfs issue 56.
            throw new CryptFsFormatException("all-zero nonce");
        }

        byte[] aData = ConcatAssociatedData(blockNo, fileId);
        var plaintext = new byte[ciphertext.Length - _core.IvLen - _core.ContentCipher.Overhead];
        if (!_core.ContentCipher.Open(nonce, ciphertext[_core.IvLen..], aData, plaintext))
        {
            throw new CryptFsFormatException($"block {blockNo}: message authentication failed");
        }
        return plaintext;
    }

    // ---- offset arithmetic -------------------------------------------------

    /// <summary>Converts a plaintext offset to the block number it falls into.</summary>
    public ulong PlainOffToBlockNo(ulong plainOffset) => plainOffset / (ulong)PlainBlockSize;

    /// <summary>Converts a ciphertext offset to the block number it falls into.</summary>
    public ulong CipherOffToBlockNo(ulong cipherOffset)
    {
        if (cipherOffset < FileHeader.HeaderLen) throw new ArgumentException($"offset {cipherOffset} is inside the file header", nameof(cipherOffset));
        return (cipherOffset - FileHeader.HeaderLen) / (ulong)CipherBlockSize;
    }

    /// <summary>The ciphertext offset at which block <paramref name="blockNo"/> starts.</summary>
    public ulong BlockNoToCipherOff(ulong blockNo) => (ulong)FileHeader.HeaderLen + blockNo * (ulong)CipherBlockSize;

    /// <summary>The plaintext offset at which block <paramref name="blockNo"/> starts.</summary>
    public ulong BlockNoToPlainOff(ulong blockNo) => blockNo * (ulong)PlainBlockSize;

    /// <summary>
    /// Calculates the plaintext size of a file from its ciphertext size. Not every ciphertext
    /// size is legal; for an illegal one this returns a best guess, like gocryptfs does.
    /// </summary>
    public ulong CipherSizeToPlainSize(ulong cipherSize)
    {
        if (cipherSize == 0) return 0;
        // A file that only has a header is what an interrupted write leaves behind.
        if (cipherSize <= FileHeader.HeaderLen) return 0;

        // If the last block is too short to hold any payload, pad it to one plaintext byte.
        ulong lastBlockSize = (cipherSize - FileHeader.HeaderLen) % (ulong)CipherBlockSize;
        if (lastBlockSize > 0 && lastBlockSize <= (ulong)BlockOverhead)
        {
            cipherSize = cipherSize - lastBlockSize + (ulong)BlockOverhead + 1;
        }

        ulong blockCount = CipherOffToBlockNo(cipherSize - 1) + 1;
        ulong overhead = (ulong)BlockOverhead * blockCount + FileHeader.HeaderLen;
        if (overhead > cipherSize) return 0;
        return cipherSize - overhead;
    }

    /// <summary>Calculates the ciphertext size of a file from its plaintext size.</summary>
    public ulong PlainSizeToCipherSize(ulong plainSize)
    {
        if (plainSize == 0) return 0;
        return PlainOffToCipherOff(plainSize - 1) + 1;
    }

    /// <summary>
    /// The highest ciphertext offset that is guaranteed to be touched when reading or writing at
    /// plaintext offset <paramref name="plainOff"/>.
    /// </summary>
    public ulong PlainOffToCipherOff(ulong plainOff)
    {
        ulong startOfBlock = BlockNoToCipherOff(PlainOffToBlockNo(plainOff));
        return startOfBlock + plainOff % (ulong)PlainBlockSize + (ulong)BlockOverhead;
    }

    /// <summary>Splits a plaintext byte range into (possibly partial) blocks.</summary>
    public List<IntraBlock> ExplodePlainRange(ulong offset, ulong length)
    {
        var blocks = new List<IntraBlock>();
        while (length > 0)
        {
            ulong blockNo = PlainOffToBlockNo(offset);
            ulong skip = offset - BlockNoToPlainOff(blockNo);
            ulong len = Math.Min(length, (ulong)PlainBlockSize - skip);
            blocks.Add(new IntraBlock(blockNo, skip, len, this));
            offset += len;
            length -= len;
        }
        return blocks;
    }
}

/// <summary>Identifies a (possibly partial) part of one file block.</summary>
public readonly record struct IntraBlock(ulong BlockNo, ulong Skip, ulong Length, ContentEnc Owner)
{
    /// <summary>True if this covers only part of a block, so writing needs read-modify-write.</summary>
    public bool IsPartial => Skip > 0 || Length < (ulong)Owner.PlainBlockSize;

    /// <summary>Ciphertext offset where this block starts.</summary>
    public ulong BlockCipherOff => Owner.BlockNoToCipherOff(BlockNo);

    /// <summary>Plaintext offset where this block starts.</summary>
    public ulong BlockPlainOff => Owner.BlockNoToPlainOff(BlockNo);
}
