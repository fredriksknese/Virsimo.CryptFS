using System.Buffers.Binary;
using System.Collections.Concurrent;
using System.Runtime.InteropServices;
using System.Security.Cryptography;

namespace CryptFsNet.Crypto;

/// <summary>
/// AES-GCM with a caller-chosen nonce length.
///
/// The BCL <see cref="AesGcm"/> only accepts 96-bit nonces, but gocryptfs uses 128-bit nonces for
/// file content (feature flag <c>GCMIV128</c>) and 96-bit nonces only for the master key of
/// filesystems created by gocryptfs v1.2 and older. Since there is no way to give the BCL a
/// pre-counter block of our own, GCM is implemented here on top of AES-ECB (which is hardware
/// accelerated) plus a table-driven GHASH.
///
/// Instances are safe to use from several threads at once.
/// </summary>
public sealed class AesGcmCipher : IAeadCipher
{
    /// <summary>Length of the authentication tag in bytes.</summary>
    public const int TagLen = 16;

    /// <summary>Keystream bytes generated per call into the block cipher.</summary>
    private const int CtrBatchBytes = 16 * 1024;

    private readonly Aes _aes;
    private readonly GhashTable _ghashTable;
    private readonly int _nonceSize;
    private readonly ConcurrentBag<Scratch> _scratchPool = [];
    private bool _disposed;

    public AesGcmCipher(ReadOnlySpan<byte> key, int nonceSize)
    {
        if (nonceSize <= 0) throw new ArgumentOutOfRangeException(nameof(nonceSize));
        _nonceSize = nonceSize;

        _aes = Aes.Create();
        _aes.Mode = CipherMode.ECB;
        _aes.Padding = PaddingMode.None;
        _aes.Key = key.ToArray();

        Span<byte> zero = stackalloc byte[16];
        Span<byte> h = stackalloc byte[16];
        zero.Clear();
        _aes.EncryptEcb(zero, h, PaddingMode.None);
        _ghashTable = new GhashTable(h);
        CryptographicOperations.ZeroMemory(h);
    }

    public int NonceSize => _nonceSize;

    public int Overhead => TagLen;

    public void Seal(ReadOnlySpan<byte> nonce, ReadOnlySpan<byte> plaintext, ReadOnlySpan<byte> associatedData, Span<byte> ciphertext)
    {
        if (nonce.Length != _nonceSize) throw new ArgumentException($"nonce must be {_nonceSize} bytes", nameof(nonce));
        if (ciphertext.Length != plaintext.Length + TagLen) throw new ArgumentException("wrong ciphertext buffer size", nameof(ciphertext));

        Span<byte> j0 = stackalloc byte[16];
        ComputeJ0(nonce, j0);

        Scratch scratch = Rent();
        try
        {
            Span<byte> counter = stackalloc byte[16];
            j0.CopyTo(counter);
            Inc32(counter);

            Span<byte> body = ciphertext[..plaintext.Length];
            Gctr(scratch, counter, plaintext, body);
            ComputeTag(scratch, j0, associatedData, body, ciphertext[plaintext.Length..]);
        }
        finally
        {
            _scratchPool.Add(scratch);
        }
    }

    public bool Open(ReadOnlySpan<byte> nonce, ReadOnlySpan<byte> ciphertext, ReadOnlySpan<byte> associatedData, Span<byte> plaintext)
    {
        if (nonce.Length != _nonceSize) throw new ArgumentException($"nonce must be {_nonceSize} bytes", nameof(nonce));
        if (ciphertext.Length < TagLen) return false;
        if (plaintext.Length != ciphertext.Length - TagLen) throw new ArgumentException("wrong plaintext buffer size", nameof(plaintext));

        ReadOnlySpan<byte> body = ciphertext[..^TagLen];
        ReadOnlySpan<byte> tag = ciphertext[^TagLen..];

        Span<byte> j0 = stackalloc byte[16];
        ComputeJ0(nonce, j0);

        Scratch scratch = Rent();
        try
        {
            Span<byte> expected = stackalloc byte[TagLen];
            ComputeTag(scratch, j0, associatedData, body, expected);
            if (!CryptographicOperations.FixedTimeEquals(expected, tag)) return false;

            Span<byte> counter = stackalloc byte[16];
            j0.CopyTo(counter);
            Inc32(counter);
            Gctr(scratch, counter, body, plaintext);
            return true;
        }
        finally
        {
            _scratchPool.Add(scratch);
        }
    }

    /// <summary>NIST SP 800-38D section 7.1 step 2: derive the pre-counter block J0.</summary>
    private void ComputeJ0(ReadOnlySpan<byte> nonce, Span<byte> j0)
    {
        if (nonce.Length == 12)
        {
            nonce.CopyTo(j0);
            j0[12] = 0; j0[13] = 0; j0[14] = 0; j0[15] = 1;
            return;
        }
        var hash = new Ghash(_ghashTable);
        hash.Update(nonce);
        hash.UpdateLengths(0, (ulong)nonce.Length * 8);
        hash.WriteTo(j0);
    }

    private void ComputeTag(Scratch scratch, ReadOnlySpan<byte> j0, ReadOnlySpan<byte> associatedData, ReadOnlySpan<byte> ciphertext, Span<byte> tag)
    {
        var hash = new Ghash(_ghashTable);
        hash.Update(associatedData);
        hash.Update(ciphertext);
        hash.UpdateLengths((ulong)associatedData.Length * 8, (ulong)ciphertext.Length * 8);

        Span<byte> s = stackalloc byte[16];
        hash.WriteTo(s);
        Gctr(scratch, j0, s, tag);
    }

    /// <summary>AES in counter mode starting at <paramref name="initialCounter"/>.</summary>
    private static void Gctr(Scratch scratch, ReadOnlySpan<byte> initialCounter, ReadOnlySpan<byte> input, Span<byte> output)
    {
        if (input.IsEmpty) return;

        Span<byte> counter = stackalloc byte[16];
        initialCounter.CopyTo(counter);

        byte[] counters = scratch.Counters;
        byte[] keystream = scratch.Keystream;
        int batchBlocks = counters.Length / 16;

        int done = 0;
        while (done < input.Length)
        {
            int remaining = input.Length - done;
            int blocks = Math.Min(batchBlocks, (remaining + 15) / 16);
            for (int i = 0; i < blocks; i++)
            {
                counter.CopyTo(counters.AsSpan(i * 16, 16));
                Inc32(counter);
            }
            scratch.Ecb.TransformBlock(counters, 0, blocks * 16, keystream, 0);

            int chunk = Math.Min(remaining, blocks * 16);
            Xor(input.Slice(done, chunk), keystream.AsSpan(0, chunk), output.Slice(done, chunk));
            done += chunk;
        }
    }

    /// <summary>XORs two buffers into a third, a machine word at a time.</summary>
    internal static void Xor(ReadOnlySpan<byte> a, ReadOnlySpan<byte> b, Span<byte> destination)
    {
        ReadOnlySpan<ulong> a64 = MemoryMarshal.Cast<byte, ulong>(a);
        ReadOnlySpan<ulong> b64 = MemoryMarshal.Cast<byte, ulong>(b);
        Span<ulong> d64 = MemoryMarshal.Cast<byte, ulong>(destination);
        for (int w = 0; w < a64.Length; w++) d64[w] = a64[w] ^ b64[w];

        for (int i = a64.Length * 8; i < a.Length; i++) destination[i] = (byte)(a[i] ^ b[i]);
    }

    /// <summary>Increments the rightmost 32 bits of the counter block, modulo 2^32.</summary>
    private static void Inc32(Span<byte> counter)
    {
        uint c = BinaryPrimitives.ReadUInt32BigEndian(counter[12..]);
        BinaryPrimitives.WriteUInt32BigEndian(counter[12..], c + 1);
    }

    private Scratch Rent()
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        return _scratchPool.TryTake(out Scratch? scratch) ? scratch : new Scratch(_aes.CreateEncryptor(), CtrBatchBytes);
    }

    /// <summary>
    /// Per-call working state. Creating an <see cref="ICryptoTransform"/> is far more expensive
    /// than using one, so they are pooled instead of being made per block.
    /// </summary>
    private sealed class Scratch(ICryptoTransform ecb, int batchBytes)
    {
        internal ICryptoTransform Ecb { get; } = ecb;
        internal byte[] Counters { get; } = new byte[batchBytes];
        internal byte[] Keystream { get; } = new byte[batchBytes];
    }

    public void Dispose()
    {
        if (_disposed) return;
        _disposed = true;
        while (_scratchPool.TryTake(out Scratch? scratch))
        {
            CryptographicOperations.ZeroMemory(scratch.Keystream);
            scratch.Ecb.Dispose();
        }
        _aes.Dispose();
    }
}
