using System.Buffers;
using CryptFsNet.Storage;

namespace CryptFsNet.Fs;

/// <summary>
/// A seekable, readable and writable <see cref="Stream"/> over one gocryptfs file, presenting the
/// plaintext view. Offsets, <see cref="Length"/> and <see cref="Position"/> are all plaintext.
///
/// This is the equivalent of gocryptfs's <c>fusefrontend.File</c>, minus FUSE: writes that touch
/// only part of a block do a read-modify-write of that block, growing a file pads the previously
/// last block, and whole blocks of zero ciphertext are passed through as file holes.
///
/// A plaintext range always maps to one contiguous run of ciphertext, so reads and writes go to
/// the store in a single call per range rather than one per 4 KiB block. On a local file that
/// saves syscalls; on a store that is a remote host it is the difference between one round trip
/// and dozens.
/// </summary>
public sealed class CryptFileStream : Stream
{
    private readonly IStoreFile _backing;
    private readonly ContentEnc _ce;
    private readonly bool _leaveOpen;
    private readonly bool _writable;

    private byte[]? _fileId;
    private long _plainLength;
    private long _position;
    private bool _disposed;

    /// <summary>
    /// Wraps an already-open ciphertext file held in a local <see cref="FileStream"/>.
    /// </summary>
    public CryptFileStream(FileStream backing, ContentEnc contentEnc, bool writable, bool leaveOpen = false)
        : this(new FileStreamStoreFile(backing), contentEnc, writable, leaveOpen)
    {
    }

    /// <summary>
    /// Wraps an already-open ciphertext file.
    /// </summary>
    /// <param name="backing">The ciphertext file. The stream takes ownership unless <paramref name="leaveOpen"/> is set.</param>
    /// <param name="contentEnc">Content encryption for the filesystem this file belongs to.</param>
    /// <param name="writable">Whether writes are permitted.</param>
    /// <param name="leaveOpen">Leave <paramref name="backing"/> open when this stream is disposed.</param>
    public CryptFileStream(IStoreFile backing, ContentEnc contentEnc, bool writable, bool leaveOpen = false)
    {
        _backing = backing;
        _ce = contentEnc;
        _writable = writable;
        _leaveOpen = leaveOpen;

        if (backing.Length >= FileHeader.HeaderLen)
        {
            var headerBuf = new byte[FileHeader.HeaderLen];
            ReadExactAt(headerBuf, 0);
            _fileId = FileHeader.Parse(headerBuf).Id;
        }
        else if (backing.Length != 0)
        {
            throw new CryptFsFormatException($"file is {backing.Length} bytes, too short to hold a {FileHeader.HeaderLen} byte header");
        }

        _plainLength = (long)_ce.CipherSizeToPlainSize((ulong)backing.Length);
    }

    /// <summary>The per-file ID from the header, or null while the file is still empty.</summary>
    public byte[]? FileId => _fileId;

    public override bool CanRead => true;

    public override bool CanSeek => true;

    public override bool CanWrite => _writable;

    /// <summary>The plaintext length of the file.</summary>
    public override long Length => _plainLength;

    public override long Position
    {
        get => _position;
        set
        {
            ArgumentOutOfRangeException.ThrowIfNegative(value);
            _position = value;
        }
    }

    // ---- reading -----------------------------------------------------------

    public override int Read(byte[] buffer, int offset, int count)
    {
        ArgumentNullException.ThrowIfNull(buffer);
        return Read(buffer.AsSpan(offset, count));
    }

    public override int Read(Span<byte> buffer)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        if (_position >= _plainLength) return 0;

        int toRead = (int)Math.Min(buffer.Length, _plainLength - _position);
        if (toRead <= 0) return 0;

        int got = ReadAt(_position, buffer[..toRead]);
        _position += got;
        return got;
    }

    /// <summary>
    /// Reads plaintext at an absolute offset without moving <see cref="Position"/>.
    /// Returns the number of bytes read, which is short only at end of file.
    /// </summary>
    public int ReadAt(long plainOffset, Span<byte> buffer)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        ArgumentOutOfRangeException.ThrowIfNegative(plainOffset);

        if (_fileId is null || plainOffset >= _plainLength) return 0;
        int want = (int)Math.Min(buffer.Length, _plainLength - plainOffset);
        if (want <= 0) return 0;

        List<IntraBlock> blocks = _ce.ExplodePlainRange((ulong)plainOffset, (ulong)want);
        if (blocks.Count == 0) return 0;

        // The blocks of one plaintext range are consecutive, so their ciphertext is one run.
        long runStart = (long)blocks[0].BlockCipherOff;
        long runEnd = Math.Min((long)blocks[^1].BlockCipherOff + _ce.CipherBlockSize, _backing.Length);
        if (runEnd <= runStart) return 0;

        int runLength = (int)(runEnd - runStart);
        byte[] run = ArrayPool<byte>.Shared.Rent(runLength);
        try
        {
            int have = _backing.Read(runStart, run.AsSpan(0, runLength));

            int written = 0;
            foreach (IntraBlock block in blocks)
            {
                byte[] plain = DecryptFromRun(run.AsSpan(0, have), runStart, block.BlockNo);
                int skip = (int)block.Skip;
                if (skip >= plain.Length) break; // hit end of file early
                int n = Math.Min((int)block.Length, plain.Length - skip);
                plain.AsSpan(skip, n).CopyTo(buffer[written..]);
                written += n;
                if (n < (int)block.Length) break;
            }
            return written;
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(run);
        }
    }

    /// <summary>Decrypts one block out of an already-read run of ciphertext.</summary>
    private byte[] DecryptFromRun(ReadOnlySpan<byte> run, long runStart, ulong blockNo)
    {
        long offsetInRun = (long)_ce.BlockNoToCipherOff(blockNo) - runStart;
        if (offsetInRun >= run.Length) return [];

        int length = (int)Math.Min(_ce.CipherBlockSize, run.Length - offsetInRun);
        if (length == 0) return [];
        return _ce.DecryptBlock(run.Slice((int)offsetInRun, length), blockNo, _fileId);
    }

    /// <summary>Reads and decrypts one whole block. Returns an empty array past end of file.</summary>
    private byte[] ReadBlock(ulong blockNo)
    {
        long cipherOff = (long)_ce.BlockNoToCipherOff(blockNo);
        long available = _backing.Length - cipherOff;
        if (available <= 0) return [];

        int toRead = (int)Math.Min(available, _ce.CipherBlockSize);
        var cipherBuf = new byte[toRead];
        int got = _backing.Read(cipherOff, cipherBuf);
        if (got == 0) return [];
        return _ce.DecryptBlock(cipherBuf.AsSpan(0, got), blockNo, _fileId);
    }

    // ---- writing -----------------------------------------------------------

    public override void Write(byte[] buffer, int offset, int count)
    {
        ArgumentNullException.ThrowIfNull(buffer);
        Write(buffer.AsSpan(offset, count));
    }

    public override void Write(ReadOnlySpan<byte> buffer)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        if (!_writable) throw new NotSupportedException("stream is read-only");
        if (buffer.IsEmpty) return;

        // Writing past the end first grows the file, so the skipped range becomes real zeros
        // (or holes) rather than a partially written block that would fail authentication.
        if (_position > _plainLength) Grow(_position);

        WriteAt(_position, buffer);
        _position += buffer.Length;
    }

    /// <summary>Writes plaintext at an absolute offset without moving <see cref="Position"/>.</summary>
    public void WriteAt(long plainOffset, ReadOnlySpan<byte> data)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        if (!_writable) throw new NotSupportedException("stream is read-only");
        if (data.IsEmpty) return;
        ArgumentOutOfRangeException.ThrowIfNegative(plainOffset);

        EnsureHeader();

        List<IntraBlock> blocks = _ce.ExplodePlainRange((ulong)plainOffset, (ulong)data.Length);

        // Every block of the range is encrypted into one buffer and written once. Only the last
        // block can come out shorter than a full one, so the run stays contiguous; the position
        // check below is what makes that an invariant rather than an assumption.
        byte[] run = ArrayPool<byte>.Shared.Rent(blocks.Count * _ce.CipherBlockSize);
        try
        {
            long runStart = (long)blocks[0].BlockCipherOff;
            long runPosition = runStart;
            int filled = 0;
            int consumed = 0;

            foreach (IntraBlock block in blocks)
            {
                ReadOnlySpan<byte> chunk = data.Slice(consumed, (int)block.Length);
                consumed += (int)block.Length;

                byte[] blockData;
                if (block.IsPartial)
                {
                    // Read-modify-write: merge the new bytes into the existing block.
                    byte[] oldData = ReadBlock(block.BlockNo);
                    blockData = MergeBlocks(oldData, chunk, (int)block.Skip);
                }
                else
                {
                    blockData = chunk.ToArray();
                }

                byte[] ciphertext = _ce.EncryptBlock(blockData, block.BlockNo, _fileId);

                if ((long)block.BlockCipherOff != runPosition)
                {
                    // Not contiguous after all: flush what we have and start a new run.
                    if (filled > 0) _backing.Write(runStart, run.AsSpan(0, filled));
                    runStart = (long)block.BlockCipherOff;
                    runPosition = runStart;
                    filled = 0;
                }

                ciphertext.CopyTo(run.AsSpan(filled));
                filled += ciphertext.Length;
                runPosition += ciphertext.Length;
            }

            if (filled > 0) _backing.Write(runStart, run.AsSpan(0, filled));
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(run);
        }

        long newEnd = plainOffset + data.Length;
        if (newEnd > _plainLength) _plainLength = newEnd;
    }

    /// <summary>Merges <paramref name="newData"/> into <paramref name="oldData"/> at an offset within one block.</summary>
    private byte[] MergeBlocks(byte[] oldData, ReadOnlySpan<byte> newData, int offset)
    {
        // Fast path for creating a file from scratch.
        if (oldData.Length == 0 && offset == 0) return newData.ToArray();

        var merged = new byte[_ce.PlainBlockSize];
        oldData.CopyTo(merged, 0);
        newData.CopyTo(merged.AsSpan(offset));

        int length = Math.Max(oldData.Length, offset + newData.Length);
        return merged.AsSpan(0, length).ToArray();
    }

    private void EnsureHeader()
    {
        if (_fileId is not null) return;
        FileHeader header = FileHeader.CreateRandom();
        _backing.Write(0, header.Pack());
        _fileId = header.Id;
    }

    // ---- resizing ----------------------------------------------------------

    public override void SetLength(long value)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        if (!_writable) throw new NotSupportedException("stream is read-only");
        ArgumentOutOfRangeException.ThrowIfNegative(value);

        if (value == _plainLength) return;
        if (value < _plainLength) Shrink(value);
        else Grow(value);
    }

    private void Shrink(long newPlainSize)
    {
        if (newPlainSize == 0)
        {
            _backing.SetLength(0);
            _fileId = null;
            _plainLength = 0;
            return;
        }

        int remainder = (int)(newPlainSize % _ce.PlainBlockSize);
        if (remainder != 0)
        {
            // The new last block is partial: re-encrypt it at its new, shorter length.
            ulong blockNo = _ce.PlainOffToBlockNo((ulong)(newPlainSize - 1));
            byte[] plain = ReadBlock(blockNo);
            if (plain.Length > remainder) plain = plain[..remainder];
            byte[] ciphertext = _ce.EncryptBlock(plain, blockNo, _fileId);
            _backing.Write((long)_ce.BlockNoToCipherOff(blockNo), ciphertext);
        }

        _backing.SetLength((long)_ce.PlainSizeToCipherSize((ulong)newPlainSize));
        _plainLength = newPlainSize;
    }

    private void Grow(long newPlainSize)
    {
        EnsureHeader();

        long oldPlainSize = _plainLength;
        long newEofOffset = newPlainSize - 1;

        if (oldPlainSize > 0)
        {
            ulong n1 = _ce.PlainOffToBlockNo((ulong)(oldPlainSize - 1));
            ulong n2 = _ce.PlainOffToBlockNo((ulong)newEofOffset);
            if (n1 == n2)
            {
                // Growing within one block: write a single zero at the new last byte and let the
                // read-modify-write path fill in the gap.
                WriteAt(newEofOffset, stackalloc byte[1]);
                _plainLength = newPlainSize;
                return;
            }
        }

        // At least one new block is created. Pad the old last block up to a block boundary first;
        // this is a no-op if it is already aligned.
        ZeroPad(oldPlainSize);

        if (newPlainSize % _ce.PlainBlockSize == 0)
        {
            // Block aligned: just extend the ciphertext file. The skipped whole blocks stay zero,
            // which is exactly how a file hole is encoded.
            _backing.SetLength((long)_ce.PlainSizeToCipherSize((ulong)newPlainSize));
            _plainLength = newPlainSize;
            return;
        }

        WriteAt(newEofOffset, stackalloc byte[1]);
        _plainLength = newPlainSize;
    }

    /// <summary>Pads the block containing <paramref name="plainSize"/> out to a full block of zeros.</summary>
    private void ZeroPad(long plainSize)
    {
        int remainder = (int)(plainSize % _ce.PlainBlockSize);
        if (remainder == 0) return;
        int padLen = _ce.PlainBlockSize - remainder;
        WriteAt(plainSize, new byte[padLen]);
    }

    // ---- stream plumbing ---------------------------------------------------

    public override long Seek(long offset, SeekOrigin origin)
    {
        long target = origin switch
        {
            SeekOrigin.Begin => offset,
            SeekOrigin.Current => _position + offset,
            SeekOrigin.End => _plainLength + offset,
            _ => throw new ArgumentOutOfRangeException(nameof(origin)),
        };
        ArgumentOutOfRangeException.ThrowIfNegative(target, nameof(offset));
        _position = target;
        return _position;
    }

    public override void Flush() => _backing.Flush();

    /// <summary>
    /// Stamps the underlying ciphertext file through this already-open handle. gocryptfs keeps
    /// no timestamps of its own, so the file's own are the only ones there are.
    /// </summary>
    public void SetLastWriteTimeUtc(DateTime value)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        _backing.SetLastWriteTimeUtc(value);
    }

    private void ReadExactAt(Span<byte> buffer, long offset)
    {
        if (_backing.Read(offset, buffer) != buffer.Length)
            throw new CryptFsFormatException($"unexpected end of file at offset {offset}");
    }

    protected override void Dispose(bool disposing)
    {
        if (_disposed) return;
        _disposed = true;
        if (disposing && !_leaveOpen) _backing.Dispose();
        base.Dispose(disposing);
    }
}
