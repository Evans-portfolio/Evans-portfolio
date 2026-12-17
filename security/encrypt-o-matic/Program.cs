using System.Security.Cryptography;

byte[] message = "A sample from Encrypt-o-matic"u8.ToArray();
byte[] context = "portfolio-demo-v1"u8.ToArray();
foreach (var cipher in Enum.GetValues<FileCipher>())
{
    byte[] key = RandomNumberGenerator.GetBytes(32);
    byte[] nonce = RandomNumberGenerator.GetBytes(12);
    byte[] encrypted = new byte[message.Length], recovered = new byte[message.Length], tag = new byte[16];
    try
    {
        FileCiphers.Encrypt(cipher, key, nonce, message, encrypted, tag, context);
        FileCiphers.Decrypt(cipher, key, nonce, encrypted, tag, recovered, context);
        if (!recovered.SequenceEqual(message)) throw new Exception("Round trip failed");
        tag[0] ^= 1;
        try
        {
            FileCiphers.Decrypt(cipher, key, nonce, encrypted, tag, recovered, context);
            throw new Exception("Modified tag was accepted");
        }
        catch (AuthenticationTagMismatchException)
        {
            Console.WriteLine($"{FileCiphers.Name(cipher)} passed round-trip and tamper checks.");
        }
    }
    catch (PlatformNotSupportedException error) { Console.WriteLine($"Skipped: {error.Message}"); }
    finally { CryptographicOperations.ZeroMemory(key); }
}
