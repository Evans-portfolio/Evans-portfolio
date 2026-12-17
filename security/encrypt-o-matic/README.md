# Encrypt-o-matic · Authenticated encryption demo

This public excerpt uses the original C# cipher implementations from a file encryption project. A new in-memory example checks that AES-GCM, ChaCha20-Poly1305 and Twofish-GCM recover the original message and reject a modified authentication tag.

Run `dotnet run` in this folder with the .NET 10 SDK. The first run restores Bouncy Castle from NuGet. Each supported cipher prints a pass message. Unsupported platform algorithms are reported separately.

[FileCipher.cs](FileCipher.cs) selects the algorithm. [TwofishCipher.cs](TwofishCipher.cs) buffers the decrypted bytes until authentication succeeds. [Program.cs](Program.cs) runs both checks with fresh keys and sample data. It never modifies user files.
