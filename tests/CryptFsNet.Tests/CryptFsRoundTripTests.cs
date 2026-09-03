using System.Text;
using CryptFsNet.Config;
using CryptFsNet.Fs;
using CryptFsNet.Names;
using Xunit;

namespace CryptFsNet.Tests;

/// <summary>
/// Exercises the write path: create a filesystem, put data in it, and read it back through a
/// freshly opened instance so nothing can be served from in-memory state.
/// </summary>
public class CryptFsRoundTripTests
{
    private const string Password = "correct horse battery staple";

    /// <summary>Test filesystems use the lowest permitted scrypt cost so the suite stays fast.</summary>
    private const int FastLogN = 10;

    private static CryptFsInitOptions Init(Action<CryptFsInitOptions>? tweak = null)
    {
        var options = new CryptFsInitOptions { Password = Password, ScryptLogN = FastLogN };
        tweak?.Invoke(options);
        return options;
    }

    public static TheoryData<string> Modes =>
    [
        "aesgcm",
        "aessiv",
        "xchacha",
        "plaintextnames",
        "deterministicnames",
    ];

    private static CryptFsInitOptions OptionsForMode(string mode) => Init(o =>
    {
        switch (mode)
        {
            case "aessiv": o.AesSiv = true; break;
            case "xchacha": o.XChaCha20Poly1305 = true; break;
            case "plaintextnames": o.PlaintextNames = true; break;
            case "deterministicnames": o.DeterministicNames = true; break;
        }
    });

    [Theory]
    [MemberData(nameof(Modes))]
    public void CreateWriteReopenRead(string mode)
    {
        using TempDir dir = TestPaths.NewTempDir();

        byte[] big = new byte[100_000];
        Random.Shared.NextBytes(big);

        using (CryptFs fs = CryptFs.Create(dir.Path, OptionsForMode(mode)))
        {
            fs.WriteAllText("hello.txt", "Hello, world!\n");
            fs.CreateDirectory("sub/deeper");
            fs.WriteAllText("sub/deeper/note.md", "nested");
            fs.WriteAllBytes("big.bin", big);
        }

        using (CryptFs fs = CryptFs.Open(dir.Path, Password))
        {
            Assert.Equal("Hello, world!\n", fs.ReadAllText("hello.txt"));
            Assert.Equal("nested", fs.ReadAllText("sub/deeper/note.md"));
            Assert.Equal(big, fs.ReadAllBytes("big.bin"));

            var names = fs.ListDirectory("").Select(e => e.Name).ToList();
            Assert.Equal(["big.bin", "hello.txt", "sub"], names);
            Assert.Equal(big.Length, fs.ListDirectory("").Single(e => e.Name == "big.bin").Length);
        }
    }

    [Theory]
    // Sizes around the 4096-byte block boundary, where the block arithmetic is easiest to get wrong.
    [InlineData(0)]
    [InlineData(1)]
    [InlineData(4095)]
    [InlineData(4096)]
    [InlineData(4097)]
    [InlineData(8192)]
    [InlineData(12345)]
    public void FileSizesRoundTripAndMatchTheDocumentedCiphertextSize(int size)
    {
        using TempDir dir = TestPaths.NewTempDir();
        byte[] data = new byte[size];
        Random.Shared.NextBytes(data);

        using CryptFs fs = CryptFs.Create(dir.Path, Init());
        fs.WriteAllBytes("f.bin", data);
        Assert.Equal(data, fs.ReadAllBytes("f.bin"));

        // 18 byte header plus 32 bytes of overhead per 4096-byte block.
        long expectedCipherSize = size == 0 ? 0 : FileHeader.HeaderLen + size + 32 * ((size + 4095) / 4096);
        Assert.Equal(expectedCipherSize, new FileInfo(fs.CipherPath("f.bin")).Length);
        Assert.Equal(size, fs.ListDirectory("").Single(e => e.Name == "f.bin").Length);
    }

    [Fact]
    public void RandomAccessReadAndWrite()
    {
        using TempDir dir = TestPaths.NewTempDir();
        using CryptFs fs = CryptFs.Create(dir.Path, Init());

        byte[] data = new byte[20_000];
        Random.Shared.NextBytes(data);
        fs.WriteAllBytes("f.bin", data);

        // Overwrite a range that straddles three blocks.
        byte[] patch = Encoding.UTF8.GetBytes(new string('P', 5000));
        using (CryptFileStream stream = fs.OpenReadWrite("f.bin"))
        {
            stream.Seek(3000, SeekOrigin.Begin);
            stream.Write(patch);
        }
        patch.CopyTo(data, 3000);
        Assert.Equal(data, fs.ReadAllBytes("f.bin"));

        // Read back a range that straddles a block boundary.
        using (CryptFileStream stream = fs.OpenRead("f.bin"))
        {
            var buffer = new byte[500];
            stream.Seek(4000, SeekOrigin.Begin);
            Assert.Equal(500, stream.Read(buffer));
            Assert.Equal(data[4000..4500], buffer);
        }
    }

    [Theory]
    [InlineData(10_000, 3_000)]   // shrink into a partial block
    [InlineData(10_000, 8_192)]   // shrink to a block boundary
    [InlineData(10_000, 0)]       // truncate to empty
    [InlineData(1_000, 5_000)]    // grow across a block boundary
    [InlineData(1_000, 2_000)]    // grow within one block
    [InlineData(0, 4_096)]        // grow from empty to exactly one block
    [InlineData(100, 200_000)]    // grow far enough to leave holes
    public void SetLengthProducesTheExpectedContent(int initialSize, int newSize)
    {
        using TempDir dir = TestPaths.NewTempDir();
        using CryptFs fs = CryptFs.Create(dir.Path, Init());

        byte[] data = new byte[initialSize];
        Random.Shared.NextBytes(data);
        fs.WriteAllBytes("f.bin", data);

        using (CryptFileStream stream = fs.OpenReadWrite("f.bin"))
        {
            stream.SetLength(newSize);
            Assert.Equal(newSize, stream.Length);
        }

        // Growing pads with zeros; shrinking keeps the leading bytes.
        byte[] expected = new byte[newSize];
        data.AsSpan(0, Math.Min(initialSize, newSize)).CopyTo(expected);
        Assert.Equal(expected, fs.ReadAllBytes("f.bin"));
    }

    [Fact]
    public void WritingPastTheEndZeroFillsTheGap()
    {
        using TempDir dir = TestPaths.NewTempDir();
        using CryptFs fs = CryptFs.Create(dir.Path, Init());

        using (CryptFileStream stream = fs.OpenWrite("sparse.bin"))
        {
            stream.Write("start"u8);
            stream.Seek(50_000, SeekOrigin.Begin);
            stream.Write("end"u8);
        }

        byte[] content = fs.ReadAllBytes("sparse.bin");
        Assert.Equal(50_003, content.Length);
        Assert.Equal("start"u8.ToArray(), content[..5]);
        Assert.Equal("end"u8.ToArray(), content[^3..]);
        Assert.All(content[5..50_000], b => Assert.Equal(0, b));
    }

    [Fact]
    public void LongNamesAreHashedAndReadBack()
    {
        using TempDir dir = TestPaths.NewTempDir();
        string longName = "long_" + new string('x', 240);

        using (CryptFs fs = CryptFs.Create(dir.Path, Init()))
        {
            fs.WriteAllText(longName, "content");
            fs.CreateDirectory(longName + "_dir");
            fs.WriteAllText(longName + "_dir/inner.txt", "inner");
        }

        using (CryptFs fs = CryptFs.Open(dir.Path, Password))
        {
            Assert.Equal("content", fs.ReadAllText(longName));
            Assert.Equal("inner", fs.ReadAllText(longName + "_dir/inner.txt"));

            CryptFsEntry entry = fs.ListDirectory("").Single(e => e.Name == longName);
            Assert.True(entry.IsLongName);
            Assert.StartsWith(LongNames.Prefix, entry.CipherName);
            Assert.True(File.Exists(Path.Combine(dir.Path, entry.CipherName + LongNames.Suffix)));
        }
    }

    [Fact]
    public void DeleteRemovesTheLongNameSidecar()
    {
        using TempDir dir = TestPaths.NewTempDir();
        string longName = "long_" + new string('y', 240);

        using CryptFs fs = CryptFs.Create(dir.Path, Init());
        fs.WriteAllText(longName, "content");
        string cipherName = fs.ListDirectory("").Single().CipherName;

        fs.DeleteFile(longName);
        Assert.False(File.Exists(Path.Combine(dir.Path, cipherName)));
        Assert.False(File.Exists(Path.Combine(dir.Path, cipherName + LongNames.Suffix)));
        Assert.Empty(fs.ListDirectory(""));
    }

    [Fact]
    public void MoveAndDelete()
    {
        using TempDir dir = TestPaths.NewTempDir();
        using CryptFs fs = CryptFs.Create(dir.Path, Init());

        fs.CreateDirectory("a");
        fs.WriteAllText("a/one.txt", "1");
        fs.Move("a/one.txt", "a/two.txt");
        Assert.Equal("1", fs.ReadAllText("a/two.txt"));
        Assert.False(fs.FileExists("a/one.txt"));

        Assert.Throws<IOException>(() => fs.DeleteDirectory("a"));
        fs.DeleteFile("a/two.txt");
        fs.DeleteDirectory("a");
        Assert.Empty(fs.ListDirectory(""));
    }

    [Fact]
    public void ImportAndExportReproduceTheTree()
    {
        using TempDir source = TestPaths.NewTempDir("plain-src");
        using TempDir vault = TestPaths.NewTempDir("vault");
        using TempDir restored = TestPaths.NewTempDir("plain-out");

        Directory.CreateDirectory(Path.Combine(source.Path, "docs", "sub"));
        File.WriteAllText(Path.Combine(source.Path, "readme.txt"), "top level");
        File.WriteAllText(Path.Combine(source.Path, "docs", "a.txt"), "alpha");
        File.WriteAllBytes(Path.Combine(source.Path, "docs", "sub", "b.bin"), new byte[9000]);

        using (CryptFs fs = CryptFs.Create(vault.Path, Init()))
        {
            int imported = fs.ImportFrom(source.Path);
            Assert.Equal(3, imported);
        }

        using (CryptFs fs = CryptFs.Open(vault.Path, Password))
        {
            Assert.Equal(3, fs.ExportTo(restored.Path));
        }

        Assert.Equal("top level", File.ReadAllText(Path.Combine(restored.Path, "readme.txt")));
        Assert.Equal("alpha", File.ReadAllText(Path.Combine(restored.Path, "docs", "a.txt")));
        Assert.Equal(9000, new FileInfo(Path.Combine(restored.Path, "docs", "sub", "b.bin")).Length);
    }

    [Fact]
    public void PasswordChangeKeepsTheData()
    {
        using TempDir dir = TestPaths.NewTempDir();

        using (CryptFs fs = CryptFs.Create(dir.Path, Init()))
        {
            fs.WriteAllText("secret.txt", "still here");
            fs.ChangePassword("a different password", FastLogN);
        }

        Assert.Throws<CryptFsPasswordException>(() => CryptFs.Open(dir.Path, Password));
        using CryptFs reopened = CryptFs.Open(dir.Path, "a different password");
        Assert.Equal("still here", reopened.ReadAllText("secret.txt"));
    }

    [Fact]
    public void MasterKeyOpensTheFilesystemWithoutThePassword()
    {
        using TempDir dir = TestPaths.NewTempDir();
        byte[] masterKey;

        using (CryptFs fs = CryptFs.Create(dir.Path, Init()))
        {
            fs.WriteAllText("f.txt", "data");
            masterKey = fs.ExportMasterKey();
        }

        using CryptFs reopened = CryptFs.Open(dir.Path, new CryptFsOpenOptions { MasterKey = masterKey });
        Assert.Equal("data", reopened.ReadAllText("f.txt"));
    }

    [Fact]
    public void ReadOnlyModeRefusesWrites()
    {
        using TempDir dir = TestPaths.NewTempDir();
        using (CryptFs fs = CryptFs.Create(dir.Path, Init())) fs.WriteAllText("f.txt", "data");

        using CryptFs fs2 = CryptFs.Open(dir.Path, new CryptFsOpenOptions { Password = Password, ReadOnly = true });
        Assert.Equal("data", fs2.ReadAllText("f.txt"));
        Assert.Throws<CryptFsException>(() => fs2.WriteAllText("g.txt", "nope"));
    }

    [Fact]
    public void TamperedCiphertextIsRejected()
    {
        using TempDir dir = TestPaths.NewTempDir();
        using CryptFs fs = CryptFs.Create(dir.Path, Init());
        fs.WriteAllText("f.txt", "authenticate me");

        string cipherPath = fs.CipherPath("f.txt");
        byte[] raw = File.ReadAllBytes(cipherPath);
        raw[^1] ^= 0x01;
        File.WriteAllBytes(cipherPath, raw);

        Assert.Throws<CryptFsFormatException>(() => fs.ReadAllText("f.txt"));
    }

    [Fact]
    public void DirectoryIvsMakeIdenticalNamesEncryptDifferently()
    {
        using TempDir dir = TestPaths.NewTempDir();
        using CryptFs fs = CryptFs.Create(dir.Path, Init());

        fs.CreateDirectory("one");
        fs.CreateDirectory("two");
        fs.WriteAllText("one/same.txt", "a");
        fs.WriteAllText("two/same.txt", "b");

        string c1 = fs.ListDirectory("one").Single().CipherName;
        string c2 = fs.ListDirectory("two").Single().CipherName;
        Assert.NotEqual(c1, c2);
    }

    [Fact]
    public void DeterministicNamesFilesystemHasNoDirIvFiles()
    {
        using TempDir dir = TestPaths.NewTempDir();
        using CryptFs fs = CryptFs.Create(dir.Path, Init(o => o.DeterministicNames = true));

        fs.CreateDirectory("one");
        fs.CreateDirectory("two");
        fs.WriteAllText("one/same.txt", "a");
        fs.WriteAllText("two/same.txt", "b");

        Assert.Empty(Directory.EnumerateFiles(dir.Path, DirIv.FileName, SearchOption.AllDirectories));
        // Without per-directory IVs the same name encrypts the same way everywhere.
        Assert.Equal(fs.ListDirectory("one").Single().CipherName, fs.ListDirectory("two").Single().CipherName);
    }

    [Fact]
    public void ConfigFileMatchesTheGocryptfsJsonLayout()
    {
        using TempDir dir = TestPaths.NewTempDir();
        using (CryptFs.Create(dir.Path, Init())) { }

        string json = File.ReadAllText(Path.Combine(dir.Path, ConfigFile.DefaultName));

        // gocryptfs writes tab-indented JSON with LF line endings and a trailing newline,
        // in struct field order.
        Assert.EndsWith("\n", json);
        Assert.DoesNotContain('\r', json);
        Assert.Contains("\n\t\"EncryptedKey\": ", json);
        Assert.Contains("\n\t\"ScryptObject\": {", json);
        Assert.Contains("\n\t\t\"Salt\": ", json);
        Assert.True(json.IndexOf("\"Creator\"", StringComparison.Ordinal) < json.IndexOf("\"EncryptedKey\"", StringComparison.Ordinal));
        Assert.True(json.IndexOf("\"ScryptObject\"", StringComparison.Ordinal) < json.IndexOf("\"Version\"", StringComparison.Ordinal));
        Assert.True(json.IndexOf("\"Version\"", StringComparison.Ordinal) < json.IndexOf("\"FeatureFlags\"", StringComparison.Ordinal));

        // A default filesystem carries exactly these flags.
        ConfigFile config = ConfigFile.Load(Path.Combine(dir.Path, ConfigFile.DefaultName));
        Assert.Equal(
            ["HKDF", "GCMIV128", "DirIV", "EMENames", "LongNames", "Raw64"],
            config.FeatureFlags);
    }

    [Fact]
    public void InitRefusesANonEmptyDirectory()
    {
        using TempDir dir = TestPaths.NewTempDir();
        File.WriteAllText(Path.Combine(dir.Path, "stray.txt"), "x");
        Assert.Throws<CryptFsException>(() => CryptFs.Create(dir.Path, Init()));
    }

    [Fact]
    public void SymlinkTargetsEncryptAndDecrypt()
    {
        using TempDir dir = TestPaths.NewTempDir();
        using CryptFs fs = CryptFs.Create(dir.Path, Init());

        // Creating real symlinks needs privileges on Windows, so check the transform itself.
        string encrypted = fs.EncryptSymlinkTarget("../some/where.txt");
        Assert.Equal("../some/where.txt", fs.DecryptSymlinkTarget(encrypted));
        Assert.Equal(string.Empty, fs.EncryptSymlinkTarget(string.Empty));
    }

    [Fact]
    public void WalkVisitsEveryEntry()
    {
        using TempDir dir = TestPaths.NewTempDir();
        using CryptFs fs = CryptFs.Create(dir.Path, Init());

        fs.CreateDirectory("a/b");
        fs.WriteAllText("a/b/c.txt", "x");
        fs.WriteAllText("top.txt", "y");

        var paths = fs.Walk().Select(x => x.Path).OrderBy(p => p, StringComparer.Ordinal).ToList();
        Assert.Equal(["a", "a/b", "a/b/c.txt", "top.txt"], paths);
    }
}
