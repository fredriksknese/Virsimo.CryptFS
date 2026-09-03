using System.Security.Cryptography;

namespace CryptFsNet.Crypto;

/// <summary>Cryptographically secure random helpers (gocryptfs's <c>cryptocore.RandBytes</c>).</summary>
public static class RandomBytes
{
    public static byte[] Get(int count)
    {
        var b = new byte[count];
        RandomNumberGenerator.Fill(b);
        return b;
    }

    public static void Fill(Span<byte> destination) => RandomNumberGenerator.Fill(destination);
}
