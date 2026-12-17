using System.Security.Cryptography;

internal enum FileCipher : byte
{
    AES = 1,
    ChaCha20 = 2,
    Twofish = 3
}

internal static class FileCiphers
{
    public static FileCipher Parse(string name)
    {
        if (name.Equals("AES", StringComparison.OrdinalIgnoreCase)) return FileCipher.AES;
        if (name.Equals("ChaCha20", StringComparison.OrdinalIgnoreCase)) return FileCipher.ChaCha20;
        if (name.Equals("Twofish", StringComparison.OrdinalIgnoreCase)) return FileCipher.Twofish;
        throw new ArgumentException("Unsupported algorithm. Choose AES, ChaCha20 or Twofish.");
    }

    public static string Name(FileCipher cipher) => cipher switch
    {
        FileCipher.AES => "AES-256-GCM",
        FileCipher.ChaCha20 => "ChaCha20-Poly1305",
        FileCipher.Twofish => "Twofish-256-GCM",
        _ => throw new ArgumentException("Unsupported algorithm identifier in encrypted file.")
    };

    public static void EnsureSupported(FileCipher cipher)
    {
        bool supported = cipher switch
        {
            FileCipher.AES => AesGcm.IsSupported,
            FileCipher.ChaCha20 => ChaCha20Poly1305.IsSupported,
            FileCipher.Twofish => true,
            _ => throw new ArgumentException("Unsupported algorithm identifier in encrypted file.")
        };
        if (!supported)
            throw new PlatformNotSupportedException($"{Name(cipher)} is not supported on this operating system.");
    }

    public static void Encrypt(FileCipher cipher, byte[] key, ReadOnlySpan<byte> nonce,
        ReadOnlySpan<byte> plaintext, Span<byte> ciphertext, Span<byte> tag, ReadOnlySpan<byte> associatedData)
    {
        EnsureSupported(cipher);
        if (cipher == FileCipher.AES)
        {
            using AesGcm aes = new AesGcm(key, 16);
            aes.Encrypt(nonce, plaintext, ciphertext, tag, associatedData);
        }
        else if (cipher == FileCipher.ChaCha20)
        {
            using ChaCha20Poly1305 chacha = new ChaCha20Poly1305(key);
            chacha.Encrypt(nonce, plaintext, ciphertext, tag, associatedData);
        }
        else
        {
            TwofishCipher.Encrypt(key, nonce, plaintext, ciphertext, tag, associatedData);
        }
    }

    public static void Decrypt(FileCipher cipher, byte[] key, ReadOnlySpan<byte> nonce,
        ReadOnlySpan<byte> ciphertext, ReadOnlySpan<byte> tag, Span<byte> plaintext, ReadOnlySpan<byte> associatedData)
    {
        EnsureSupported(cipher);
        if (cipher == FileCipher.AES)
        {
            using AesGcm aes = new AesGcm(key, 16);
            aes.Decrypt(nonce, ciphertext, tag, plaintext, associatedData);
        }
        else if (cipher == FileCipher.ChaCha20)
        {
            using ChaCha20Poly1305 chacha = new ChaCha20Poly1305(key);
            chacha.Decrypt(nonce, ciphertext, tag, plaintext, associatedData);
        }
        else
        {
            TwofishCipher.Decrypt(key, nonce, ciphertext, tag, plaintext, associatedData);
        }
    }
}
