using System.Security.Cryptography;
using System.Text;

namespace AZ.PagePasswordProtection;

public static class PasswordService
{
    // OWASP guidance for PBKDF2-HMAC-SHA256. Stored per credential so it can be raised later.
    public const int CurrentIterations = 600_000;
    private const int MaxInputLength = 128; // bound the work an anonymous request can trigger
    // No 0/O/1/I/L so passwords can be read out or typed without mistakes. 31 symbols, about 4.95 bits each.
    private const string Alphabet = "ABCDEFGHJKMNPQRSTUVWXYZ23456789";

    /// <summary>Generates a 24-symbol (about 119-bit) CSPRNG password, shown as XXXX-XXXX-XXXX-XXXX-XXXX-XXXX.</summary>
    public static string Generate()
    {
        var chars = new char[24];
        for (var i = 0; i < chars.Length; i++)
            chars[i] = Alphabet[RandomNumberGenerator.GetInt32(Alphabet.Length)];
        var s = new string(chars);
        return string.Join('-', Enumerable.Range(0, 6).Select(i => s.Substring(i * 4, 4)));
    }

    public static (string Hash, string Salt, int Iterations) Hash(string password)
    {
        var salt = RandomNumberGenerator.GetBytes(16);
        var hash = Derive(Normalize(password), salt, CurrentIterations);
        return (Convert.ToBase64String(hash), Convert.ToBase64String(salt), CurrentIterations);
    }

    public static bool Verify(string? password, PageCredential credential)
    {
        if (string.IsNullOrEmpty(password) || password.Length > MaxInputLength) return false;
        try
        {
            var expected = Convert.FromBase64String(credential.Hash);
            var actual = Derive(Normalize(password), Convert.FromBase64String(credential.Salt), credential.Iterations);
            return CryptographicOperations.FixedTimeEquals(expected, actual);
        }
        catch (FormatException) { return false; }
    }

    // Forgiving of copy/paste artefacts and case; entropy is still about 119 bits.
    private static string Normalize(string p) =>
        new string(p.Where(c => c != '-' && !char.IsWhiteSpace(c)).ToArray()).ToUpperInvariant();

    private static byte[] Derive(string password, byte[] salt, int iterations) =>
        Rfc2898DeriveBytes.Pbkdf2(Encoding.UTF8.GetBytes(password), salt, iterations, HashAlgorithmName.SHA256, 32);
}
