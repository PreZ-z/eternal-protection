using System;
using System.Buffers.Binary;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Reflection;
using System.Security.Cryptography;
using System.Text;
using WraithByte.Bytecode.IR;

namespace WraithByte.Obfuscation.Encryption;

/// <summary>RFC 8439 AEAD, with explicit purpose separation and deterministic unique nonces.</summary>
public sealed class AuthenticatedEncryption : IDisposable
{
    private readonly byte[] _constantKey = RandomNumberGenerator.GetBytes(32);
    private readonly byte[] _payloadKey = RandomNumberGenerator.GetBytes(32);
    private readonly HashSet<ulong> _constantNonces = new();
    private bool _payloadSealed, _disposed;
    private readonly uint _buildSeed;
    public AuthenticatedEncryption(uint buildSeed) => _buildSeed = buildSeed;

    public static byte[] Nonce(uint chunkId, uint constantIndex)
    {
        byte[] result = new byte[12];
        "WBC3"u8.CopyTo(result);
        BinaryPrimitives.WriteUInt32LittleEndian(result.AsSpan(4), chunkId);
        BinaryPrimitives.WriteUInt32LittleEndian(result.AsSpan(8), constantIndex);
        return result;
    }
    public static byte[] ConstantAad(uint buildSeed, uint chunkId, uint constantIndex)
    {
        byte[] result = new byte[16];
        "WBK3"u8.CopyTo(result);
        BinaryPrimitives.WriteUInt32LittleEndian(result.AsSpan(4), buildSeed);
        BinaryPrimitives.WriteUInt32LittleEndian(result.AsSpan(8), chunkId);
        BinaryPrimitives.WriteUInt32LittleEndian(result.AsSpan(12), constantIndex);
        return result;
    }
    public static byte[] Seal(ReadOnlySpan<byte> key, ReadOnlySpan<byte> nonce, ReadOnlySpan<byte> plaintext, ReadOnlySpan<byte> aad)
    {
        if (!ChaCha20Poly1305.IsSupported) throw new PlatformNotSupportedException("ChaCha20-Poly1305 is unavailable on this .NET platform.");
        var result = new byte[plaintext.Length + 16];
        using var cipher = new ChaCha20Poly1305(key);
        cipher.Encrypt(nonce, plaintext, result.AsSpan(0, plaintext.Length), result.AsSpan(plaintext.Length), aad);
        return result;
    }
    public static byte[] Open(ReadOnlySpan<byte> key, ReadOnlySpan<byte> nonce, ReadOnlySpan<byte> sealedValue, ReadOnlySpan<byte> aad)
    {
        if (sealedValue.Length < 16) throw new CryptographicException("Truncated AEAD envelope.");
        var result = new byte[sealedValue.Length - 16];
        using var cipher = new ChaCha20Poly1305(key);
        cipher.Decrypt(nonce, sealedValue[..^16], sealedValue[^16..], result, aad);
        return result;
    }
    public byte[] ProtectConstant(Constant constant, int chunkId, int index)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        if (chunkId < 0 || index < 0) throw new ArgumentOutOfRangeException();
        ulong identity = ((ulong)(uint)chunkId << 32) | (uint)index;
        if (!_constantNonces.Add(identity)) throw new CryptographicException("Refusing nonce reuse for a constant.");
        var plain = EncodeConstant(constant);
        try { return Seal(_constantKey, Nonce((uint)chunkId, (uint)index), plain, ConstantAad(_buildSeed, (uint)chunkId, (uint)index)); }
        finally { CryptographicOperations.ZeroMemory(plain); }
    }
    public static byte[] EncodeConstant(Constant c)
    {
        switch (c.Type)
        {
            case ConstantType.Nil: return new byte[] { 0 };
            case ConstantType.Boolean: return new byte[] { 1, (bool)c.Data! ? (byte)1 : (byte)0 };
            case ConstantType.Number:
                byte[] number = new byte[9]; number[0] = 2;
                BinaryPrimitives.WriteInt64LittleEndian(number.AsSpan(1), BitConverter.DoubleToInt64Bits((double)c.Data!));
                return number;
            case ConstantType.String:
                byte[] bytes = Encoding.Latin1.GetBytes((string)c.Data!);
                var str = new byte[bytes.Length + 1]; str[0] = 3; bytes.CopyTo(str, 1); return str;
            default: throw new InvalidDataException("Unknown constant type.");
        }
    }
    public byte[] ProtectPayload(byte[] data)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        if (_payloadSealed) throw new CryptographicException("Payload key/nonce pair already used.");
        _payloadSealed = true;
        byte[] nonce = new byte[12]; "WBP3"u8.CopyTo(nonce);
        BinaryPrimitives.WriteUInt32LittleEndian(nonce.AsSpan(4), _buildSeed);
        byte[] aad = new byte[8]; "WBE3"u8.CopyTo(aad);
        BinaryPrimitives.WriteUInt32LittleEndian(aad.AsSpan(4), _buildSeed);
        return Seal(_payloadKey, nonce, data, aad);
    }
    public static string QuoteBytes(byte[] bytes) => "\"" + string.Concat(bytes.Select(b => "\\" + b.ToString("D3"))) + "\"";
    private static (string First, string Second) Shares(byte[] key)
    {
        byte[] first = RandomNumberGenerator.GetBytes(key.Length);
        byte[] second = key.Select((value, index) => (byte)(value ^ first[index])).ToArray();
        return (QuoteBytes(first), QuoteBytes(second));
    }
    public string EmitKeys()
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        var a = Shares(_constantKey); var b = Shares(_payloadKey);
        return $"local ConstKey=JoinKey({a.First},{a.Second});local PayloadKey=JoinKey({b.First},{b.Second});";
    }
    public static string RuntimeSource()
    {
        using var stream = typeof(AuthenticatedEncryption).Assembly.GetManifestResourceStream("WraithByte.Runtime.AuthenticatedCipher.lua")
            ?? throw new InvalidOperationException("Missing embedded cipher runtime.");
        using var reader = new StreamReader(stream);
        return reader.ReadToEnd();
    }
    public void Dispose()
    {
        _disposed = true;
        CryptographicOperations.ZeroMemory(_constantKey);
        CryptographicOperations.ZeroMemory(_payloadKey);
    }
}
