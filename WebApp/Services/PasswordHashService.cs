using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;

namespace WebApp.Services
{
    public static class PasswordHashService
    {
        public static string HashPassword(string password)
        {
            byte[] hash = SHA256.HashData(Encoding.UTF8.GetBytes(password));
            return Convert.ToHexString(hash).ToLowerInvariant();
        }

        public static bool VerifyPassword(string password, string storedPassword)
        {
            if (string.IsNullOrWhiteSpace(storedPassword) || !Regex.IsMatch(storedPassword, "^[a-fA-F0-9]{64}$"))
                return false;

            string actualHash = HashPassword(password);

            return CryptographicOperations.FixedTimeEquals(
                Encoding.UTF8.GetBytes(actualHash),
                Encoding.UTF8.GetBytes(storedPassword.ToLowerInvariant()));
        }
    }
}
