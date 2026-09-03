using System.Security.Cryptography;

namespace CryptFsNet.Crypto;

/// <summary>
/// AES-CMAC (RFC 4493 / NIST SP 800-38B). Used as the building block of AES-SIV.
/// </summary>
internal sealed class AesCmac : IDisposable
{
    private readonly Aes _aes;
    private readonly byte[] _k1 = new byte[16];
    private readonly byte[] _k2 = new byte[16];

    internal AesCmac(ReadOnlySpan<byte> key)
    {
        _aes = Aes.Create();
        _aes.Mode = CipherMode.ECB;
        _aes.Padding = PaddingMode.None;
        _aes.Key = key.ToArray();

        Span<byte> l = stackalloc byte[16];
        Span<byte> zero = stackalloc byte[16];
        zero.Clear();
        _aes.EncryptEcb(zero, l, PaddingMode.None);
        Dbl(l, _k1);
        Dbl(_k1, _k2);
        CryptographicOperations.ZeroMemory(l);
    }

    /// <summary>
    /// Doubling in GF(2^128) with the "leftmost bit first" convention used by CMAC and SIV:
    /// a left shift by one bit, XOR 0x87 into the last byte if the top bit was set.
    /// </summary>
    internal static void Dbl(ReadOnlySpan<byte> input, Span<byte> output)
    {
        int carry = input[0] >> 7;
        for (int i = 0; i < 15; i++)
        {
            output[i] = (byte)((input[i] << 1) | (input[i + 1] >> 7));
        }
        output[15] = (byte)(input[15] << 1);
        output[15] ^= (byte)(0x87 * carry);
    }

    internal void ComputeMac(ReadOnlySpan<byte> data, Span<byte> mac)
    {
        // Number of blocks; an empty message still has one (padded) block.
        int fullBlocks = data.Length == 0 ? 0 : (data.Length - 1) / 16;
        int totalLen = (fullBlocks + 1) * 16;

        byte[] buffer = new byte[totalLen];
        data[..(fullBlocks * 16)].CopyTo(buffer);

        ReadOnlySpan<byte> tail = data[(fullBlocks * 16)..];
        Span<byte> last = buffer.AsSpan(fullBlocks * 16, 16);
        if (tail.Length == 16)
        {
            // Complete final block: XOR with subkey K1.
            for (int i = 0; i < 16; i++) last[i] = (byte)(tail[i] ^ _k1[i]);
        }
        else
        {
            // Incomplete final block: 10* padding, XOR with subkey K2.
            tail.CopyTo(last);
            last[tail.Length] = 0x80;
            for (int i = 0; i < 16; i++) last[i] ^= _k2[i];
        }

        byte[] output = new byte[totalLen];
        Span<byte> iv = stackalloc byte[16];
        iv.Clear();
        _aes.EncryptCbc(buffer, iv, output, PaddingMode.None);
        output.AsSpan(totalLen - 16, 16).CopyTo(mac);

        CryptographicOperations.ZeroMemory(buffer);
        CryptographicOperations.ZeroMemory(output);
    }

    public void Dispose()
    {
        CryptographicOperations.ZeroMemory(_k1);
        CryptographicOperations.ZeroMemory(_k2);
        _aes.Dispose();
    }
}
