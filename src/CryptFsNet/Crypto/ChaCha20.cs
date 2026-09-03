using System.Buffers.Binary;
using System.Security.Cryptography;

namespace CryptFsNet.Crypto;

/// <summary>
/// ChaCha20 (RFC 8439) and HChaCha20 (the XChaCha20 key-derivation step).
///
/// Implemented in managed code rather than using <see cref="System.Security.Cryptography.ChaCha20Poly1305"/>
/// because that type is not available on every OS/platform combination, and because XChaCha20
/// needs HChaCha20, which the BCL does not expose.
/// </summary>
internal static class ChaCha20
{
    // "expand 32-byte k"
    private const uint C0 = 0x61707865, C1 = 0x3320646e, C2 = 0x79622d32, C3 = 0x6b206574;

    internal const int KeySize = 32;
    internal const int BlockSize = 64;

    /// <summary>
    /// XORs <paramref name="input"/> with the ChaCha20 keystream for (key, nonce) starting at
    /// block <paramref name="initialCounter"/>.
    /// </summary>
    internal static void XorKeyStream(ReadOnlySpan<byte> key, ReadOnlySpan<byte> nonce, uint initialCounter, ReadOnlySpan<byte> input, Span<byte> output)
    {
        if (key.Length != KeySize) throw new ArgumentException("key must be 32 bytes", nameof(key));
        if (nonce.Length != 12) throw new ArgumentException("nonce must be 12 bytes", nameof(nonce));

        Span<uint> state = stackalloc uint[16];
        InitState(state, key, nonce, initialCounter);

        Span<byte> block = stackalloc byte[BlockSize];
        int offset = 0;
        while (offset < input.Length)
        {
            Block(state, block);
            state[12]++;

            int n = Math.Min(BlockSize, input.Length - offset);
            for (int i = 0; i < n; i++) output[offset + i] = (byte)(input[offset + i] ^ block[i]);
            offset += n;
        }
        CryptographicOperations.ZeroMemory(block);
    }

    /// <summary>Produces <paramref name="output"/>.Length bytes of raw keystream.</summary>
    internal static void KeyStream(ReadOnlySpan<byte> key, ReadOnlySpan<byte> nonce, uint initialCounter, Span<byte> output)
    {
        Span<uint> state = stackalloc uint[16];
        InitState(state, key, nonce, initialCounter);

        Span<byte> block = stackalloc byte[BlockSize];
        int offset = 0;
        while (offset < output.Length)
        {
            Block(state, block);
            state[12]++;
            int n = Math.Min(BlockSize, output.Length - offset);
            block[..n].CopyTo(output[offset..]);
            offset += n;
        }
        CryptographicOperations.ZeroMemory(block);
    }

    /// <summary>
    /// HChaCha20: derives a 32-byte subkey from a 32-byte key and a 16-byte nonce.
    /// This is what turns ChaCha20 into XChaCha20.
    /// </summary>
    internal static void HChaCha20(ReadOnlySpan<byte> key, ReadOnlySpan<byte> nonce16, Span<byte> subkey)
    {
        if (key.Length != KeySize) throw new ArgumentException("key must be 32 bytes", nameof(key));
        if (nonce16.Length != 16) throw new ArgumentException("nonce must be 16 bytes", nameof(nonce16));

        Span<uint> s = stackalloc uint[16];
        s[0] = C0; s[1] = C1; s[2] = C2; s[3] = C3;
        for (int i = 0; i < 8; i++) s[4 + i] = BinaryPrimitives.ReadUInt32LittleEndian(key[(i * 4)..]);
        for (int i = 0; i < 4; i++) s[12 + i] = BinaryPrimitives.ReadUInt32LittleEndian(nonce16[(i * 4)..]);

        Rounds(s);

        // HChaCha20 output is the first and last row, without feed-forward addition.
        for (int i = 0; i < 4; i++) BinaryPrimitives.WriteUInt32LittleEndian(subkey[(i * 4)..], s[i]);
        for (int i = 0; i < 4; i++) BinaryPrimitives.WriteUInt32LittleEndian(subkey[(16 + i * 4)..], s[12 + i]);
    }

    private static void InitState(Span<uint> state, ReadOnlySpan<byte> key, ReadOnlySpan<byte> nonce, uint counter)
    {
        state[0] = C0; state[1] = C1; state[2] = C2; state[3] = C3;
        for (int i = 0; i < 8; i++) state[4 + i] = BinaryPrimitives.ReadUInt32LittleEndian(key[(i * 4)..]);
        state[12] = counter;
        state[13] = BinaryPrimitives.ReadUInt32LittleEndian(nonce);
        state[14] = BinaryPrimitives.ReadUInt32LittleEndian(nonce[4..]);
        state[15] = BinaryPrimitives.ReadUInt32LittleEndian(nonce[8..]);
    }

    private static void Block(ReadOnlySpan<uint> state, Span<byte> output)
    {
        Span<uint> x = stackalloc uint[16];
        state.CopyTo(x);
        Rounds(x);
        for (int i = 0; i < 16; i++)
        {
            BinaryPrimitives.WriteUInt32LittleEndian(output[(i * 4)..], x[i] + state[i]);
        }
    }

    private static void Rounds(Span<uint> x)
    {
        for (int i = 0; i < 10; i++)
        {
            // Column rounds
            QuarterRound(x, 0, 4, 8, 12);
            QuarterRound(x, 1, 5, 9, 13);
            QuarterRound(x, 2, 6, 10, 14);
            QuarterRound(x, 3, 7, 11, 15);
            // Diagonal rounds
            QuarterRound(x, 0, 5, 10, 15);
            QuarterRound(x, 1, 6, 11, 12);
            QuarterRound(x, 2, 7, 8, 13);
            QuarterRound(x, 3, 4, 9, 14);
        }
    }

    private static void QuarterRound(Span<uint> x, int a, int b, int c, int d)
    {
        x[a] += x[b]; x[d] = System.Numerics.BitOperations.RotateLeft(x[d] ^ x[a], 16);
        x[c] += x[d]; x[b] = System.Numerics.BitOperations.RotateLeft(x[b] ^ x[c], 12);
        x[a] += x[b]; x[d] = System.Numerics.BitOperations.RotateLeft(x[d] ^ x[a], 8);
        x[c] += x[d]; x[b] = System.Numerics.BitOperations.RotateLeft(x[b] ^ x[c], 7);
    }
}
