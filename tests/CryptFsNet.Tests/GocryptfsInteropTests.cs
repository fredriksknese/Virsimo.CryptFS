using CryptFsNet.Config;
using CryptFsNet.Fs;
using CryptFsNet.Names;
using Xunit;

namespace CryptFsNet.Tests;

/// <summary>
/// Reads the example filesystems that ship with gocryptfs, which were produced by the real
/// implementation. Passing these means the port agrees with gocryptfs on the actual on-disk bytes:
/// scrypt, the master key wrapping, EME file names, directory IVs, long names, the file header and
/// every content-encryption backend.
/// </summary>
public class GocryptfsInteropTests
{
    private const string Password = "test";
    private const string StatusTxtContent = "It works!\n";

    private const string LongName255 =
        "longname_255_xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx"
        + "xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx"
        + "xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx"
        + "xxxxxxxxxxxxxxxxxxxxxxxx";

    /// <summary>
    /// The path of a gocryptfs example filesystem, or null when the vendored gocryptfs checkout is
    /// absent. Callers return early in that case, so the suite still runs without the fixtures.
    /// </summary>
    private static string? TryExampleFs(string name)
    {
        string? root = TestPaths.ExampleFilesystems;
        if (root is null) return null;
        string path = Path.Combine(root, name);
        return Directory.Exists(path) ? path : null;
    }

    [Theory]
    [InlineData("v0.7")]                       // 128-bit GCM IVs, no HKDF, padded base64
    [InlineData("v0.9")]                       // adds long names
    [InlineData("v1.1-aessiv")]                // AES-SIV content encryption
    [InlineData("v1.3")]                       // adds HKDF and Raw64
    [InlineData("v2.2-xchacha")]               // XChaCha20-Poly1305
    [InlineData("v2.2-deterministic-names")]   // no gocryptfs.diriv files
    [InlineData("v0.7-plaintextnames")]        // names not encrypted
    public void ExampleFilesystem_DecryptsWithPassword(string name)
    {
        string? dir = TryExampleFs(name);
        if (dir is null) return;
        using CryptFs fs = CryptFs.Open(dir, Password);

        Assert.Equal(StatusTxtContent, fs.ReadAllText("status.txt"));
        Assert.Equal("status.txt", fs.ReadSymlink("rel"));
        Assert.Equal("/a/b/c/d", fs.ReadSymlink("abs"));

        IReadOnlyList<CryptFsEntry> entries = fs.ListDirectory("", out var bad);
        Assert.Empty(bad);
        Assert.Contains(entries, e => e.Name == "status.txt");
        Assert.Contains(entries, e => e.Name == "rel");
        Assert.Contains(entries, e => e.Name == "abs");

        // The reported plaintext size must match the real content length.
        CryptFsEntry status = entries.Single(e => e.Name == "status.txt");
        Assert.Equal(StatusTxtContent.Length, status.Length);
    }

    [Theory]
    [InlineData("v0.9")]
    [InlineData("v1.1-aessiv")]
    [InlineData("v1.3")]
    [InlineData("v2.2-xchacha")]
    [InlineData("v2.2-deterministic-names")]
    public void ExampleFilesystem_ReadsLongName(string name)
    {
        string? dir = TryExampleFs(name);
        if (dir is null) return;
        using CryptFs fs = CryptFs.Open(dir, Password);

        Assert.Equal(StatusTxtContent, fs.ReadAllText(LongName255));

        CryptFsEntry entry = fs.ListDirectory("").Single(e => e.Name == LongName255);
        Assert.True(entry.IsLongName);
        Assert.StartsWith(LongNames.Prefix, entry.CipherName);
    }

    [Theory]
    [InlineData("v1.3")]
    [InlineData("v2.2-xchacha")]
    [InlineData("v2.2-deterministic-names")]
    public void ExampleFilesystem_NameEncryptionIsBitExact(string name)
    {
        // EME is deterministic, so re-encrypting a decrypted name must reproduce the exact bytes
        // gocryptfs wrote. This exercises the encrypt direction, which decryption alone does not.
        string? dir = TryExampleFs(name);
        if (dir is null) return;
        using CryptFs fs = CryptFs.Open(dir, Password);

        foreach (CryptFsEntry entry in fs.ListDirectory(""))
        {
            string reEncrypted = fs.EncryptPath(entry.Name);
            Assert.Equal(entry.CipherName, reEncrypted);
        }
    }

    [Fact]
    public void ExampleFilesystem_OpensWithExplicitMasterKey()
    {
        // gocryptfs's own test mounts v1.3 with this key; it also documents the pre-HKDF flags.
        string? dir = TryExampleFs("v0.9");
        if (dir is null) return;
        byte[] masterKey = Convert.FromHexString("1cafe3f4bc3164662214c47cecd89bf34e078fe4f5faeea78b7cab02884f5e1c");

        using CryptFs fs = CryptFs.Open(dir, new CryptFsOpenOptions
        {
            MasterKey = masterKey,
            // v0.9 predates HKDF and Raw64; the config file still supplies the flags here.
        });
        Assert.Equal(StatusTxtContent, fs.ReadAllText("status.txt"));
    }

    [Fact]
    public void ExampleFilesystem_WrongPasswordIsRejected()
    {
        string? dir = TryExampleFs("v1.3");
        if (dir is null) return;
        Assert.Throws<CryptFsPasswordException>(() => CryptFs.Open(dir, "wrong password"));
    }

    // ---- gocryptfs-xray fixtures ------------------------------------------

    [Fact]
    public void XrayFixture_DumpsTheDocumentedMasterKey()
    {
        string? root = TestPaths.XrayTests;
        if (root is null) return;

        ConfigFile config = ConfigFile.Load(Path.Combine(root, "aesgcm_fs", ConfigFile.DefaultName));
        byte[] masterKey = config.DecryptMasterKey("test"u8);
        Assert.Equal(
            "b4d8b25c324dd6eaa328c9906e8a2a3c6038552a042ced4326cfff210c62957a",
            Convert.ToHexString(masterKey).ToLowerInvariant());
    }

    [Theory]
    [InlineData("aesgcm_fs", "VnvoeSetPaOFjZDaZAh0lA",
        "8932adf303fe0289679d47fa84d2b241",
        "c8536b4bfd92f5dc3c1e2ac29f116d4a", "2de68f4965779bb137ef2b3c20453556")]
    [InlineData("aessiv_fs", "klepPXQJIaEDaIx-yurAqQ",
        "d839806747918e345633fcdd0988e67c",
        "1d3ce2b13260f83766ccf9a670478a4b", "7eb947d2adf18adf3bed39bbc8052968")]
    public void XrayFixture_HeaderAndBlockIvsMatchTheRecordedXrayOutput(
        string fsName, string cipherFile, string expectedFileId, string expectedIv0, string expectedIv1)
    {
        string? root = TestPaths.XrayTests;
        if (root is null) return;

        byte[] raw = File.ReadAllBytes(Path.Combine(root, fsName, cipherFile));
        Assert.Equal(5082, raw.Length);

        FileHeader header = FileHeader.Parse(raw.AsSpan(0, FileHeader.HeaderLen));
        Assert.Equal(FileHeader.CurrentVersion, header.Version);
        Assert.Equal(expectedFileId, Convert.ToHexString(header.Id).ToLowerInvariant());

        // Block 0 starts at offset 18 and is 4128 bytes; block 1 follows at 4146 and is 936 bytes.
        Assert.Equal(expectedIv0, Convert.ToHexString(raw.AsSpan(18, 16)).ToLowerInvariant());
        Assert.Equal(expectedIv1, Convert.ToHexString(raw.AsSpan(4146, 16)).ToLowerInvariant());
    }

    [Theory]
    [InlineData("aesgcm_fs", "VnvoeSetPaOFjZDaZAh0lA")]
    [InlineData("aessiv_fs", "klepPXQJIaEDaIx-yurAqQ")]
    public void XrayFixture_ContentAndNameDecrypt(string fsName, string cipherFile)
    {
        string? root = TestPaths.XrayTests;
        if (root is null) return;

        string dir = Path.Combine(root, fsName);
        using CryptFs fs = CryptFs.Open(dir, Password);

        // The name must decrypt, and re-encrypting it must reproduce the on-disk name exactly.
        CryptFsEntry entry = Assert.Single(fs.ListDirectory("", out var bad));
        Assert.Empty(bad);
        Assert.Equal(cipherFile, entry.CipherName);
        Assert.Equal(cipherFile, fs.EncryptPath(entry.Name));

        // 5082 ciphertext bytes = 18 header + 4128 + 936 => 5000 plaintext bytes.
        byte[] content = fs.ReadAllBytes(entry.Name);
        Assert.Equal(5000, content.Length);
        Assert.Equal(5000, entry.Length);
    }
}
