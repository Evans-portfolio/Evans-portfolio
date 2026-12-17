using System.Security.Cryptography;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Engines;
using Org.BouncyCastle.Crypto.Modes;
using Org.BouncyCastle.Crypto.Parameters;

internal static class TwofishCipher
{
    // Twofish has a 128-bit block size, so Bouncy Castle's GCM mode can
    // authenticate it using the same 12-byte nonce and 16-byte tag layout.
    public static void Encrypt(byte[] key, ReadOnlySpan<byte> nonce,
        ReadOnlySpan<byte> plaintext, Span<byte> ciphertext, Span<byte> tag,
        ReadOnlySpan<byte> associatedData)
    {
        GcmBlockCipher cipher = Create(true, key, nonce, associatedData);
        byte[] combined = new byte[cipher.GetOutputSize(plaintext.Length)];
        try
        {
            int written = cipher.ProcessBytes(plaintext, combined);
            written += cipher.DoFinal(combined.AsSpan(written));
            if (written != ciphertext.Length + tag.Length)
                throw new CryptographicException("Unexpected Twofish output length.");
            combined.AsSpan(0, ciphertext.Length).CopyTo(ciphertext);
            combined.AsSpan(ciphertext.Length, tag.Length).CopyTo(tag);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(combined);
        }
    }

    public static void Decrypt(byte[] key, ReadOnlySpan<byte> nonce,
        ReadOnlySpan<byte> ciphertext, ReadOnlySpan<byte> tag, Span<byte> plaintext,
        ReadOnlySpan<byte> associatedData)
    {
        GcmBlockCipher cipher = Create(false, key, nonce, associatedData);
        byte[] combined = new byte[ciphertext.Length + tag.Length];
        byte[] verified = new byte[cipher.GetOutputSize(combined.Length)];
        try
        {
            ciphertext.CopyTo(combined);
            tag.CopyTo(combined.AsSpan(ciphertext.Length));
            int written = cipher.ProcessBytes(combined, verified);
            // DoFinal verifies the tag. Do not expose any plaintext before this succeeds.
            written += cipher.DoFinal(verified.AsSpan(written));
            if (written != plaintext.Length)
                throw new CryptographicException("Unexpected Twofish plaintext length.");
            verified.AsSpan(0, written).CopyTo(plaintext);
        }
        catch (InvalidCipherTextException error)
        {
            throw new AuthenticationTagMismatchException("Twofish authentication failed.", error);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(combined);
            CryptographicOperations.ZeroMemory(verified);
        }
    }

    private static GcmBlockCipher Create(bool encrypting, byte[] key,
        ReadOnlySpan<byte> nonce, ReadOnlySpan<byte> associatedData)
    {
        GcmBlockCipher cipher = new GcmBlockCipher(new TwofishEngine());
        cipher.Init(encrypting, new AeadParameters(new KeyParameter(key), 128,
            nonce.ToArray(), associatedData.ToArray()));
        return cipher;
    }
}
