using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace ElysiumXAuth.Services;

public static class SecurityHelper
{
    private const int SaltBytes = 16;
    private const int HashBytes = 32;
    private const int Iterations = 100_000;
    private static readonly char[] KeyAlphabet = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789".ToCharArray();

    public static string HashPassword(string password)
    {
        byte[] salt = RandomNumberGenerator.GetBytes(SaltBytes);
        byte[] hash = Rfc2898DeriveBytes.Pbkdf2(password, salt, Iterations, HashAlgorithmName.SHA256, HashBytes);
        return $"{Convert.ToBase64String(salt)}:{Convert.ToBase64String(hash)}";
    }

    public static bool VerifyPassword(string password, string stored)
    {
        if (string.IsNullOrWhiteSpace(stored) || !stored.Contains(':')) return false;
        string[] parts = stored.Split(':', 2);
        try
        {
            byte[] salt = Convert.FromBase64String(parts[0]);
            byte[] expected = Convert.FromBase64String(parts[1]);
            byte[] actual = Rfc2898DeriveBytes.Pbkdf2(password, salt, Iterations, HashAlgorithmName.SHA256, expected.Length);
            return CryptographicOperations.FixedTimeEquals(actual, expected);
        }
        catch
        {
            return false;
        }
    }

    public static string GenerateHexSecret(int byteCount = 24)
        => Convert.ToHexString(RandomNumberGenerator.GetBytes(byteCount)).ToLowerInvariant();

    public static string GenerateShortId(int length = 10)
    {
        var chars = new char[length];
        for (int i = 0; i < length; i++)
            chars[i] = KeyAlphabet[RandomNumberGenerator.GetInt32(KeyAlphabet.Length)];
        return new string(chars);
    }

    public static string GenerateLicenseKey(string prefix)
    {
        string cleanPrefix = string.IsNullOrWhiteSpace(prefix)
            ? "ELYSIUM"
            : new string(prefix.Trim().ToUpperInvariant().Where(char.IsLetterOrDigit).Take(10).ToArray());
        if (string.IsNullOrEmpty(cleanPrefix)) cleanPrefix = "ELYSIUM";
        return $"{cleanPrefix}-{Segment(4)}-{Segment(4)}-{Segment(4)}";
    }

    private static string Segment(int len)
    {
        var chars = new char[len];
        for (int i = 0; i < len; i++)
            chars[i] = KeyAlphabet[RandomNumberGenerator.GetInt32(KeyAlphabet.Length)];
        return new string(chars);
    }

    public static string CreateAdminToken(string username, string secret, TimeSpan lifetime)
        => CreateScopedToken(username, "admin", 0, secret, lifetime);

    public static string CreateScopedToken(string username, string role, long appId, string secret, TimeSpan lifetime)
    {
        var payload = JsonSerializer.Serialize(new AdminTokenPayload(
            username,
            role,
            appId,
            DateTimeOffset.UtcNow.Add(lifetime).ToUnixTimeSeconds()
        ));
        string payloadB64 = Base64UrlEncode(Encoding.UTF8.GetBytes(payload));
        string sigB64 = Base64UrlEncode(ComputeHmac(payloadB64, secret));
        return $"{payloadB64}.{sigB64}";
    }

    public static string? ValidateAdminToken(string? token, string secret)
    {
        var actor = ValidateScopedToken(token, secret);
        return actor is { Role: "admin" } ? actor.Value.Subject : null;
    }

    public static (string Subject, string Role, long AppId)? ValidateScopedToken(string? token, string secret)
    {
        if (string.IsNullOrWhiteSpace(token)) return null;
        string[] parts = token.Split('.', 2);
        if (parts.Length != 2) return null;
        try
        {
            byte[] expectedSig = ComputeHmac(parts[0], secret);
            byte[] actualSig = Base64UrlDecode(parts[1]);
            if (!CryptographicOperations.FixedTimeEquals(expectedSig, actualSig)) return null;
            string json = Encoding.UTF8.GetString(Base64UrlDecode(parts[0]));
            var payload = JsonSerializer.Deserialize<AdminTokenPayload>(json);
            if (payload is null || payload.Exp < DateTimeOffset.UtcNow.ToUnixTimeSeconds()) return null;
            string role = string.IsNullOrWhiteSpace(payload.Role) ? "admin" : payload.Role;
            return (payload.Sub, role, payload.AppId);
        }
        catch
        {
            return null;
        }
    }

    private static byte[] ComputeHmac(string data, string secret)
    {
        using var hmac = new HMACSHA256(Encoding.UTF8.GetBytes(secret));
        return hmac.ComputeHash(Encoding.UTF8.GetBytes(data));
    }

    private static string Base64UrlEncode(byte[] data)
        => Convert.ToBase64String(data).TrimEnd('=').Replace('+', '-').Replace('/', '_');

    private static byte[] Base64UrlDecode(string input)
    {
        string padded = input.Replace('-', '+').Replace('_', '/');
        switch (padded.Length % 4)
        {
            case 2: padded += "=="; break;
            case 3: padded += "="; break;
        }
        return Convert.FromBase64String(padded);
    }

    private sealed record AdminTokenPayload(string Sub, string? Role, long AppId, long Exp);
}
