using System.Buffers.Binary;
using System.Security.Cryptography;

namespace CryptFsNet.Crypto;

/// <summary>
/// scrypt key derivation (RFC 7914). The .NET BCL has no scrypt, so it is implemented here on
/// top of the BCL's PBKDF2-HMAC-SHA256. gocryptfs uses scrypt to wrap the master key in
/// gocryptfs.conf, with N = 2^logN, r = 8, p = 1 by default.
/// </summary>
public static class Scrypt
{
    /// <summary>Derives <paramref name="dkLen"/> bytes from a password.</summary>
    /// <param name="password">Password bytes.</param>
    /// <param name="salt">Salt bytes.</param>
    /// <param name="n">CPU/memory cost; must be a power of two greater than 1.</param>
    /// <param name="r">Block size parameter.</param>
    /// <param name="p">Parallelization parameter.</param>
    /// <param name="dkLen">Requested output length in bytes.</param>
    public static byte[] DeriveKey(ReadOnlySpan<byte> password, ReadOnlySpan<byte> salt, int n, int r, int p, int dkLen)
    {
        if (n < 2 || (n & (n - 1)) != 0) throw new ArgumentException("N must be a power of two greater than 1", nameof(n));
        if (r < 1) throw new ArgumentOutOfRangeException(nameof(r));
        if (p < 1) throw new ArgumentOutOfRangeException(nameof(p));
        if (dkLen < 1) throw new ArgumentOutOfRangeException(nameof(dkLen));
        // Guard against absurd allocations from a hostile config file.
        if ((long)r * p >= 1 << 30) throw new ArgumentException("scrypt parameters too large");
        if ((long)n * r * 128 > int.MaxValue) throw new ArgumentException("scrypt parameters too large");

        int blockLen = 128 * r;
        byte[] b = Rfc2898DeriveBytes.Pbkdf2(password, salt, 1, HashAlgorithmName.SHA256, blockLen * p);

        // scryptROMix on each of the p blocks. They are independent, so this parallelizes cleanly.
        if (p == 1)
        {
            RoMix(b.AsSpan(0, blockLen), n, r);
        }
        else
        {
            Parallel.For(0, p, i => RoMix(b.AsSpan(i * blockLen, blockLen), n, r));
        }

        byte[] result = Rfc2898DeriveBytes.Pbkdf2(password, b, 1, HashAlgorithmName.SHA256, dkLen);
        CryptographicOperations.ZeroMemory(b);
        return result;
    }

    private static void RoMix(Span<byte> block, int n, int r)
    {
        int blockLen = 128 * r;
        int words = blockLen / 4;

        uint[] x = new uint[words];
        for (int i = 0; i < words; i++) x[i] = BinaryPrimitives.ReadUInt32LittleEndian(block[(i * 4)..]);

        uint[] v = new uint[(long)words * n <= int.MaxValue ? words * n : throw new ArgumentException("scrypt parameters too large")];
        uint[] y = new uint[words];

        for (int i = 0; i < n; i++)
        {
            Array.Copy(x, 0, v, i * words, words);
            BlockMix(x, y, r);
        }
        for (int i = 0; i < n; i++)
        {
            // j = Integerify(X) mod N: the last 64-byte block's first word, little endian
            int j = (int)(x[(2 * r - 1) * 16] & (uint)(n - 1));
            int off = j * words;
            for (int k = 0; k < words; k++) x[k] ^= v[off + k];
            BlockMix(x, y, r);
        }

        for (int i = 0; i < words; i++) BinaryPrimitives.WriteUInt32LittleEndian(block[(i * 4)..], x[i]);

        Array.Clear(v);
        Array.Clear(x);
        Array.Clear(y);
    }

    /// <summary>scryptBlockMix: writes the mixed result back into <paramref name="x"/>.</summary>
    private static void BlockMix(uint[] x, uint[] y, int r)
    {
        Span<uint> t = stackalloc uint[16];

        // X = B[2r-1]
        x.AsSpan((2 * r - 1) * 16, 16).CopyTo(t);

        for (int i = 0; i < 2 * r; i++)
        {
            for (int k = 0; k < 16; k++) t[k] ^= x[i * 16 + k];
            Salsa20Core8(t);
            // Even blocks go to the first half of the output, odd blocks to the second half.
            int outIndex = (i % 2 == 0 ? i / 2 : r + i / 2) * 16;
            t.CopyTo(y.AsSpan(outIndex, 16));
        }

        Array.Copy(y, x, x.Length);
    }

    /// <summary>The Salsa20/8 core function operating on 16 little-endian words in place.</summary>
    private static void Salsa20Core8(Span<uint> block)
    {
        Span<uint> x = stackalloc uint[16];
        block.CopyTo(x);

        for (int i = 0; i < 4; i++)
        {
            // Column round
            x[4] ^= Rotl(x[0] + x[12], 7); x[8] ^= Rotl(x[4] + x[0], 9);
            x[12] ^= Rotl(x[8] + x[4], 13); x[0] ^= Rotl(x[12] + x[8], 18);
            x[9] ^= Rotl(x[5] + x[1], 7); x[13] ^= Rotl(x[9] + x[5], 9);
            x[1] ^= Rotl(x[13] + x[9], 13); x[5] ^= Rotl(x[1] + x[13], 18);
            x[14] ^= Rotl(x[10] + x[6], 7); x[2] ^= Rotl(x[14] + x[10], 9);
            x[6] ^= Rotl(x[2] + x[14], 13); x[10] ^= Rotl(x[6] + x[2], 18);
            x[3] ^= Rotl(x[15] + x[11], 7); x[7] ^= Rotl(x[3] + x[15], 9);
            x[11] ^= Rotl(x[7] + x[3], 13); x[15] ^= Rotl(x[11] + x[7], 18);
            // Row round
            x[1] ^= Rotl(x[0] + x[3], 7); x[2] ^= Rotl(x[1] + x[0], 9);
            x[3] ^= Rotl(x[2] + x[1], 13); x[0] ^= Rotl(x[3] + x[2], 18);
            x[6] ^= Rotl(x[5] + x[4], 7); x[7] ^= Rotl(x[6] + x[5], 9);
            x[4] ^= Rotl(x[7] + x[6], 13); x[5] ^= Rotl(x[4] + x[7], 18);
            x[11] ^= Rotl(x[10] + x[9], 7); x[8] ^= Rotl(x[11] + x[10], 9);
            x[9] ^= Rotl(x[8] + x[11], 13); x[10] ^= Rotl(x[9] + x[8], 18);
            x[12] ^= Rotl(x[15] + x[14], 7); x[13] ^= Rotl(x[12] + x[15], 9);
            x[14] ^= Rotl(x[13] + x[12], 13); x[15] ^= Rotl(x[14] + x[13], 18);
        }

        for (int i = 0; i < 16; i++) block[i] += x[i];
    }

    private static uint Rotl(uint value, int count) => System.Numerics.BitOperations.RotateLeft(value, count);
}
