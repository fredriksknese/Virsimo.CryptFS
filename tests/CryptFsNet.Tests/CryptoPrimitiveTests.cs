using System.Security.Cryptography;
using CryptFsNet;
using CryptFsNet.Crypto;
using Xunit;

namespace CryptFsNet.Tests;

/// <summary>
/// Test vectors for the low-level primitives. These come from the relevant RFCs and from
/// gocryptfs's own unit tests, so a change here would mean a change to the on-disk format.
/// </summary>
public class CryptoPrimitiveTests
{
    private static byte[] Hex(string s) => Convert.FromHexString(s.Replace(" ", "").Replace("\n", ""));

    // ---- HKDF (gocryptfs internal/cryptocore/hkdf_test.go) -----------------

    [Theory]
    // masterkey, info, expected
    [InlineData("00", "EME filename encryption", "9ba3cddd48c6339c6e56ebe85f0281d6e9051be4104176e65cb0f8a6f77ae6b4")]
    [InlineData("01", "EME filename encryption", "e8a2499f48700b954f31de732efd04abce822f5c948e7fbc0896607be0d36d12")]
    [InlineData("01", "AES-GCM file content encryption", "9137f2e67a842484137f3c458f357f204c30d7458f94f432fa989be96854a649")]
    [InlineData("01", "AES-SIV file content encryption", "0bfa5da7d9724d4753269940d36898e2c0f3717c0fee86ada58b5fd6c08cc26c")]
    public void HkdfDerive_MatchesGocryptfs(string repeatedByte, string info, string expected)
    {
        byte[] masterKey = new byte[32];
        Array.Fill(masterKey, Convert.FromHexString(repeatedByte)[0]);
        byte[] got = CryptoCore.HkdfDerive(masterKey, info, 32);
        Assert.Equal(expected, Convert.ToHexString(got).ToLowerInvariant());
    }

    // ---- scrypt (RFC 7914 section 11) --------------------------------------

    [Fact]
    public void Scrypt_Rfc7914Vector1()
    {
        byte[] got = Scrypt.DeriveKey([], [], 16, 1, 1, 64);
        Assert.Equal(
            "77d6576238657b203b19ca42c18a0497f16b4844e3074ae8dfdffa3fede21442"
            + "fcd0069ded0948f8326a753a0fc81f17e8d3e0fb2e0d3628cf35e20c38d18906",
            Convert.ToHexString(got).ToLowerInvariant());
    }

    [Fact]
    public void Scrypt_Rfc7914Vector2()
    {
        byte[] got = Scrypt.DeriveKey("password"u8, "NaCl"u8, 1024, 8, 16, 64);
        Assert.Equal(
            "fdbabe1c9d3472007856e7190d01e9fe7c6ad7cbc8237830e77376634b373162"
            + "2eaf30d92e22a3886ff109279d9830dac727afb94a83ee6d8360cbdfa2cc0640",
            Convert.ToHexString(got).ToLowerInvariant());
    }

    [Fact]
    public void Scrypt_Rfc7914Vector3()
    {
        byte[] got = Scrypt.DeriveKey("pleaseletmein"u8, "SodiumChloride"u8, 16384, 8, 1, 64);
        Assert.Equal(
            "7023bdcb3afd7348461c06cd81fd38ebfda8fbba904f8e3ea9b543f6545da1f2"
            + "d5432955613f0fcf62d49705242a9af9e61e85dc0d651e40dfcf017b45575887",
            Convert.ToHexString(got).ToLowerInvariant());
    }

    // ---- AES-GCM -----------------------------------------------------------

    [Fact]
    public void AesGcm_MatchesBclFor96BitNonce()
    {
        // Our managed GCM must agree with the platform implementation where they overlap.
        byte[] key = RandomBytes.Get(32);
        byte[] nonce = RandomBytes.Get(12);
        byte[] plaintext = RandomBytes.Get(1000);
        byte[] aad = RandomBytes.Get(29);

        byte[] expectedCipher = new byte[plaintext.Length];
        byte[] expectedTag = new byte[16];
        using (var bcl = new AesGcm(key, 16)) bcl.Encrypt(nonce, plaintext, expectedCipher, expectedTag, aad);

        using var ours = new AesGcmCipher(key, 12);
        byte[] got = ours.Seal(nonce, plaintext, aad);
        Assert.Equal(Convert.ToHexString(expectedCipher) + Convert.ToHexString(expectedTag), Convert.ToHexString(got));

        byte[]? roundTrip = ours.Open(nonce, got, aad);
        Assert.NotNull(roundTrip);
        Assert.Equal(plaintext, roundTrip);
    }

    [Fact]
    public void AesGcm_LongNonceRoundTripAndTamperDetection()
    {
        byte[] key = RandomBytes.Get(32);
        byte[] nonce = RandomBytes.Get(16);
        byte[] plaintext = RandomBytes.Get(4096);
        byte[] aad = RandomBytes.Get(24);

        using var gcm = new AesGcmCipher(key, 16);
        byte[] ct = gcm.Seal(nonce, plaintext, aad);
        Assert.Equal(plaintext.Length + 16, ct.Length);

        byte[]? opened = gcm.Open(nonce, ct, aad);
        Assert.NotNull(opened);
        Assert.Equal(plaintext, opened);

        // A single flipped bit anywhere must fail authentication.
        ct[100] ^= 1;
        Assert.Null(gcm.Open(nonce, ct, aad));
    }

    // ---- AES-SIV (RFC 5297 appendix A) -------------------------------------

    [Fact]
    public void AesSiv_Rfc5297AppendixA1()
    {
        byte[] key = Hex("fffefdfcfbfaf9f8f7f6f5f4f3f2f1f0f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff");
        byte[] ad = Hex("101112131415161718191a1b1c1d1e1f2021222324252627");
        byte[] plaintext = Hex("112233445566778899aabbccddee");

        using var siv = new AesSivCipher(key);
        byte[] got = siv.EncryptRfc5297([ad], plaintext);
        Assert.Equal(
            "85632d07c6e8f37f950acd320a2ecc9340c02b9690c4dc04daef7f6afe5c",
            Convert.ToHexString(got).ToLowerInvariant());

        byte[]? back = siv.DecryptRfc5297([ad], got);
        Assert.NotNull(back);
        Assert.Equal(plaintext, back);
    }

    [Fact]
    public void AesSiv_Rfc5297AppendixA2()
    {
        byte[] key = Hex("7f7e7d7c7b7a79787776757473727170404142434445464748494a4b4c4d4e4f");
        byte[] ad1 = Hex("00112233445566778899aabbccddeeffdeaddadadeaddadaffeeddccbbaa99887766554433221100");
        byte[] ad2 = Hex("102030405060708090a0");
        byte[] nonce = Hex("09f911029d74e35bd84156c5635688c0");
        byte[] plaintext = Hex("7468697320697320736f6d6520706c61696e7465787420746f20656e6372797074207573696e67205349562d414553");

        using var siv = new AesSivCipher(key);
        byte[] got = siv.EncryptRfc5297([ad1, ad2, nonce], plaintext);
        Assert.Equal(
            "7bdb6e3b432667eb06f4d14bff2fbd0fcb900f2fddbe404326601965c889bf17"
            + "dba77ceb094fa663b7a3f748ba8af829ea64ad544a272e9c485b62a3fd5c0d",
            Convert.ToHexString(got).ToLowerInvariant());
    }

    [Fact]
    public void AesSiv_AeadShapeMatchesRfcCallWithNonceLast()
    {
        // gocryptfs's siv_aead passes (authData, nonce) as the associated-data vector, so the
        // AEAD wrapper and the plain RFC interface must agree.
        byte[] key = RandomBytes.Get(64);
        byte[] nonce = RandomBytes.Get(16);
        byte[] aad = RandomBytes.Get(24);
        byte[] plaintext = RandomBytes.Get(100);

        using var siv = new AesSivCipher(key);
        byte[] viaAead = siv.Seal(nonce, plaintext, aad);
        byte[] viaRfc = siv.EncryptRfc5297([aad, nonce], plaintext);
        Assert.Equal(Convert.ToHexString(viaRfc), Convert.ToHexString(viaAead));
    }

    [Fact]
    public void AesSiv_RoundTrip()
    {
        byte[] key = RandomBytes.Get(64);
        byte[] nonce = RandomBytes.Get(16);
        byte[] aad = RandomBytes.Get(24);
        byte[] plaintext = RandomBytes.Get(4096);

        using var siv = new AesSivCipher(key);
        byte[] ct = siv.Seal(nonce, plaintext, aad);
        Assert.Equal(plaintext.Length + 16, ct.Length);

        byte[]? pt = siv.Open(nonce, ct, aad);
        Assert.NotNull(pt);
        Assert.Equal(plaintext, pt);

        ct[20] ^= 0x80;
        Assert.Null(siv.Open(nonce, ct, aad));
    }

    // ---- ChaCha20 / Poly1305 (RFC 8439) ------------------------------------

    [Fact]
    public void ChaCha20_Rfc8439Section212()
    {
        byte[] key = Hex("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f");
        byte[] nonce = Hex("000000090000004a00000000");
        byte[] keystream = new byte[64];
        ChaCha20.KeyStream(key, nonce, 1, keystream);
        Assert.Equal(
            "10f1e7e4d13b5915500fdd1fa32071c4c7d1f4c733c068030422aa9ac3d46c4e"
            + "d2826446079faa0914c2d705d98b02a2b5129cd1de164eb9cbd083e8a2503c4e",
            Convert.ToHexString(keystream).ToLowerInvariant());
    }

    [Fact]
    public void Poly1305_Rfc8439Section2531()
    {
        byte[] key = Hex("85d6be7857556d337f4452fe42d506a80103808afb0db2fd4abff6af4149f51b");
        byte[] msg = "Cryptographic Forum Research Group"u8.ToArray();
        var poly = new Poly1305(key);
        poly.Update(msg);
        byte[] tag = new byte[16];
        poly.Finish(tag);
        Assert.Equal("a8061dc1305136c6c22b8baf0c0127a9", Convert.ToHexString(tag).ToLowerInvariant());
    }

    [Fact]
    public void XChaCha20Poly1305_RoundTrip()
    {
        byte[] key = RandomBytes.Get(32);
        byte[] nonce = RandomBytes.Get(24);
        byte[] aad = RandomBytes.Get(24);
        byte[] plaintext = RandomBytes.Get(4096);

        using var aead = new XChaCha20Poly1305Cipher(key);
        byte[] ct = aead.Seal(nonce, plaintext, aad);
        byte[]? pt = aead.Open(nonce, ct, aad);
        Assert.NotNull(pt);
        Assert.Equal(plaintext, pt);

        ct[0] ^= 1;
        Assert.Null(aead.Open(nonce, ct, aad));
    }

    // ---- EME ---------------------------------------------------------------

    [Fact]
    public void Eme_RoundTrip()
    {
        byte[] key = RandomBytes.Get(32);
        byte[] tweak = RandomBytes.Get(16);
        using var eme = new EmeCipher(key);

        foreach (int blocks in new[] { 1, 2, 3, 16, 128 })
        {
            byte[] plaintext = RandomBytes.Get(blocks * 16);
            byte[] ct = eme.Encrypt(tweak, plaintext);
            Assert.Equal(plaintext.Length, ct.Length);
            Assert.Equal(plaintext, eme.Decrypt(tweak, ct));
        }
    }
}
