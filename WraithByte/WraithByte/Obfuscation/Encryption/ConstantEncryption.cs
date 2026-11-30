using System;
using System.Collections.Generic;
using System.Linq;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;

namespace WraithByte.Obfuscation.Encryption
{
    public class Decryptor
    {
        public int[] Table;
        public int SLen = 0;
        public string Name;
        // Per-build positional scramble constants (PosMul odd 1-255, PosAdd 0-255)
        public int PosMul;
        public int PosAdd;

        public string XorString(byte key, string input)
        {
            var sb = new StringBuilder(input.Length);
            foreach (var c in input)
                sb.Append((char)((byte)c ^ key));
            return sb.ToString();
        }

        public string Encrypt(byte[] bytes)
        {
            List<byte> encrypted = new List<byte>();
            int L = Table.Length;
            for (var index = 0; index < bytes.Length; index++)
            {
                int pos = index + 1;
                byte posTerm = (byte)((pos * PosMul + PosAdd) % 256);
                encrypted.Add((byte)(bytes[index] ^ Table[index % L] ^ posTerm));
            }
            return $"(DecryptStringForm(\"{string.Join("", Table.Select(t => "\\" + t.ToString()))}\",\"{string.Join("", encrypted.Select(t => "\\" + t.ToString()))}\",{Table.Length},{PosMul},{PosAdd}))";
        }

        public string EncryptCiphertext(byte[] bytes)
        {
            List<byte> encrypted = new List<byte>();
            int L = Table.Length;
            for (var index = 0; index < bytes.Length; index++)
            {
                int pos = index + 1;
                byte posTerm = (byte)((pos * PosMul + PosAdd) % 256);
                encrypted.Add((byte)(bytes[index] ^ Table[index % L] ^ posTerm));
            }
            return "\"" + string.Join("", encrypted.Select(t => "\\" + t.ToString())) + "\"";
        }

        public string KeyString => "\"" + string.Join("", Table.Select(t => "\\" + t.ToString())) + "\"";

        public Decryptor(string name, int maxLen)
        {
            Name = name;
            var buf = new byte[maxLen];
            RandomNumberGenerator.Fill(buf);
            Table = buf.Select(b => (int)b).ToArray();
            // Odd multiplier 1-255, random addend 0-255
            PosMul = RandomNumberGenerator.GetInt32(0, 128) * 2 + 1;
            PosAdd = RandomNumberGenerator.GetInt32(0, 256);
        }
    }

    public class ConstantEncryption
    {
        private string _src;
        private ObfuscationSettings _settings;
        private Encoding LuaEncoding = Encoding.GetEncoding(28591);

        public static string String(int length)
        {
            const string chars = "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
            return new string(Enumerable.Repeat(chars, length).Select(s => s[RandomNumberGenerator.GetInt32(s.Length)]).ToArray());
        }

        public Decryptor GenerateG(MatchCollection matches)
        {
            int len = 0;

            for (int i = 0; i < matches.Count; i++)
            {
                int l = matches[i].Length;
                if (l > len)
                    len = l;
            }

            return new Decryptor(String(50), len);
        }

        public static byte[] UnescapeLuaString(string str)
        {
            List<byte> bytes = new List<byte>();

            int i = 0;
            while (i < str.Length)
            {
                char cur = str[i++];
                if (cur == '\\')
                {
                    char next = str[i++];

                    switch (next)
                    {
                        case 'a':
                            bytes.Add((byte)'\a');
                            break;

                        case 'b':
                            bytes.Add((byte)'\b');
                            break;

                        case 'f':
                            bytes.Add((byte)'\f');
                            break;

                        case 'n':
                            bytes.Add((byte)'\n');
                            break;

                        case 'r':
                            bytes.Add((byte)'\r');
                            break;

                        case 't':
                            bytes.Add((byte)'\t');
                            break;

                        case 'v':
                            bytes.Add((byte)'\v');
                            break;

                        case '\\':
                            bytes.Add((byte)'\\');
                            break;

                        case '\'':
                            bytes.Add((byte)'\'');
                            break;

                        case '\"':
                            bytes.Add((byte)'\"');
                            break;

                        case 'x':
                            if (i + 1 < str.Length)
                            {
                                string hex = str.Substring(i, 2);
                                if (byte.TryParse(hex, System.Globalization.NumberStyles.HexNumber, null, out byte bVal))
                                {
                                    bytes.Add(bVal);
                                    i += 2;
                                    break;
                                }
                            }
                            bytes.Add((byte)'x');
                            break;

                        case 'z':
                            while (i < str.Length && char.IsWhiteSpace(str[i]))
                                i++;
                            break;

                        default:
                            {
                                if (!char.IsDigit(next))
                                {
                                    if (next <= 255)
                                        bytes.Add((byte)next);
                                    else
                                        bytes.AddRange(Encoding.UTF8.GetBytes(new[] { next }));
                                }
                                else
                                {
                                    string s = next.ToString();
                                    for (int j = 0; j < 2; j++)
                                    {
                                        if (i >= str.Length)
                                            break;

                                        char n = str[i];
                                        if (char.IsDigit(n))
                                        {
                                            s = s + n;
                                            i++;
                                        }
                                        else
                                            break;
                                    }

                                    if (int.TryParse(s, out int decVal))
                                        bytes.Add((byte)(decVal & 0xFF));
                                    else
                                        bytes.Add((byte)next);
                                }

                                break;
                            }
                    }
                }
                else
                {
                    if (cur <= 255)
                        bytes.Add((byte)cur);
                    else
                        bytes.AddRange(Encoding.UTF8.GetBytes(new[] { cur }));
                }
            }

            return bytes.ToArray();
        }

        public string EncryptStrings()
        {
            const string encRegex = @"(['""])?(?(1)((?:[^\\]|\\.)*?)\1|\[(=*)\[(.*?)\]\3\])";

            if (_settings.EncryptStrings)
            {
                Regex r = new Regex(encRegex, RegexOptions.Singleline | RegexOptions.Compiled);

                int indDiff = 0;
                var matches = r.Matches(_src);

                Decryptor dec = GenerateG(matches);

                foreach (Match m in matches)
                {
                    string before = _src.Substring(0, m.Index + indDiff);
                    string after = _src.Substring(m.Index + indDiff + m.Length);

                    string captured = m.Groups[2].Value + m.Groups[4].Value;

                    string nStr = before + dec.Encrypt(m.Groups[2].Value != "" ? UnescapeLuaString(captured) : LuaEncoding.GetBytes(captured));
                    nStr += after;

                    indDiff += nStr.Length - _src.Length;
                    _src = nStr;
                }
            }

            return _src;
        }

        public class StringEncryptionResult
        {
            public string KeyString = "\"\"";
            public int KeyLength = 0;
            public string CiphertextTable = "";
            public bool HasStrings = false;
            public int PosMul = 7;
            public int PosAdd = 13;
        }

        public static StringEncryptionResult EncryptByteListStructured(ObfuscationSettings settings, List<byte[]> byteList)
        {
            var res = new StringEncryptionResult();
            if (byteList.Count == 0)
                return res;

            res.HasStrings = true;

            if (!settings.EncryptStrings)
            {
                var rawItems = byteList.Select(b => "\"" + string.Join("", b.Select(x => "\\" + x.ToString())) + "\"");
                res.CiphertextTable = string.Join(",", rawItems);
                return res;
            }

            int maxLen = 1;
            foreach (var b in byteList)
            {
                if (b.Length > maxLen)
                    maxLen = b.Length;
            }

            Decryptor dec = new Decryptor(String(50), maxLen);
            List<string> encryptedItems = new List<string>(byteList.Count);

            foreach (var b in byteList)
            {
                encryptedItems.Add(dec.EncryptCiphertext(b));
            }

            res.KeyString = dec.KeyString;
            res.KeyLength = dec.Table.Length;
            res.PosMul = dec.PosMul;
            res.PosAdd = dec.PosAdd;
            res.CiphertextTable = string.Join(",", encryptedItems);
            return res;
        }

        public static string EncryptByteList(ObfuscationSettings settings, List<byte[]> byteList)
        {
            if (byteList.Count == 0)
                return "";

            if (!settings.EncryptStrings)
            {
                var rawItems = byteList.Select(b => "\"" + string.Join("", b.Select(x => "\\" + x.ToString())) + "\"");
                return string.Join(",", rawItems);
            }

            int maxLen = 1;
            foreach (var b in byteList)
            {
                if (b.Length > maxLen)
                    maxLen = b.Length;
            }

            Decryptor dec = new Decryptor(String(50), maxLen);
            List<string> encryptedItems = new List<string>(byteList.Count);

            foreach (var b in byteList)
            {
                encryptedItems.Add(dec.Encrypt(b));
            }

            return string.Join(",", encryptedItems);
        }

        public ConstantEncryption(ObfuscationSettings settings, string source)
        {
            _settings = settings;
            _src = source;
        }
    }
}