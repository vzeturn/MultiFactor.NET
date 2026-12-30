using System.Security.Cryptography;
using System.Text;

namespace MM.Auth.Crypto.Aes.Tests;

/// <summary>
/// An in-memory key provider. A real host would resolve these from a secret manager; nothing about
/// the protector's contract changes.
/// </summary>
public sealed class FakeKeyProvider : IMfaKeyProvider
{
    private readonly Dictionary<string, byte[]> _keys = [];

    public FakeKeyProvider(string currentKeyId = "k1")
    {
        CurrentKeyId = currentKeyId;
        _keys[currentKeyId] = RandomNumberGenerator.GetBytes(32);
    }

    public string CurrentKeyId { get; }

    public ValueTask<ReadOnlyMemory<byte>> GetCurrentKeyAsync(CancellationToken ct = default) =>
        ValueTask.FromResult<ReadOnlyMemory<byte>>(_keys[CurrentKeyId]);

    public ValueTask<ReadOnlyMemory<byte>?> GetKeyAsync(string keyId, CancellationToken ct = default) =>
        ValueTask.FromResult<ReadOnlyMemory<byte>?>(
            _keys.TryGetValue(keyId, out var key) ? key : (ReadOnlyMemory<byte>?)null);
}

public class AesGcmSecretProtectorTests
{
    private static readonly byte[] Plaintext = Encoding.UTF8.GetBytes("a-totp-secret-value");

    private readonly FakeKeyProvider _keys = new();
    private readonly AesGcmSecretProtector _protector;

    public AesGcmSecretProtectorTests() => _protector = new AesGcmSecretProtector(_keys);

    [Fact]
    public async Task A_tampered_ciphertext_does_not_open()
    {
        var blob = await _protector.ProtectAsync(Plaintext, "secret");
        blob[^1] ^= 0xFF;

        await Assert.ThrowsAnyAsync<CryptographicException>(
            async () => await _protector.UnprotectAsync(blob, "secret"));
    }
}
