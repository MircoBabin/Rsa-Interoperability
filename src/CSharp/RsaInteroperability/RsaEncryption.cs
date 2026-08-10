/*
Rsa-Interoperability
https://github.com/MircoBabin/Rsa-Interoperability - MIT license

Copyright (c) 2026 Mirco Babin

Permission is hereby granted, free of charge, to any person
obtaining a copy of this software and associated documentation
files (the "Software"), to deal in the Software without
restriction, including without limitation the rights to use,
copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the
Software is furnished to do so, subject to the following
conditions:

The above copyright notice and this permission notice shall be
included in all copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND,
EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES
OF MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND
NONINFRINGEMENT. IN NO EVENT SHALL THE AUTHORS OR COPYRIGHT
HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER LIABILITY,
WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING
FROM, OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR
OTHER DEALINGS IN THE SOFTWARE.
*/

/*
Version: 10 august 2026

Minimal Dot Net 4.7 is required.
*/

using System;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;

namespace RsaInteroperability
{
    public class RsaEncryption
    {
        private RSACryptoServiceProvider publicKey;
        private RSACryptoServiceProvider privateKey;
        private byte[] aes256SymmetricKey;

        public RsaEncryption(byte[] pemPublicKey, byte[] pemPrivateKey = null)
        {
            // todo: add privateKeyPassword

            // pem is in ASCII format, so use utf-8 to decode.

            string strPublicKey = null;
            string strPrivateKey = null;

            UTF8Encoding utf8 = new UTF8Encoding();
            if (pemPublicKey != null) strPublicKey = utf8.GetString(pemPublicKey);
            if (pemPrivateKey != null) strPrivateKey = utf8.GetString(pemPrivateKey);

            construct(strPublicKey, strPrivateKey);
        }

        public RsaEncryption(string pemPublicKey, string pemPrivateKey = null)
        {
            // todo: add privateKeyPassword
            construct(pemPublicKey, pemPrivateKey);
        }

        private void construct(string pemPublicKey, string pemPrivateKey)
        {
            // todo: add privateKeyPassword
            aes256SymmetricKey = null;

            loadPublicKey(pemPublicKey);
            loadPrivateKey(pemPrivateKey);
        }

        public void testPrivateKey()
        {
            if (privateKey == null) throw new Exception("private key is missing");

            UTF8Encoding utf8 = new UTF8Encoding();
            createSignatureWithPrivateKey(utf8.GetBytes("Test if private key and public key are a valid keypair: " + DateTimeOffset.UtcNow.ToUnixTimeSeconds()));

            byte[] savedKey;
            if (issetAes256SymmetricKey())
                savedKey = getAes256SymmetricKey();
            else
                savedKey = null;
            try
            {
                var testkey = utf8.GetBytes("12345678901234567890123456789012");
                setAes256SymmetricKey(testkey);
                if (!byteArraysAreEqual(testkey, getAes256SymmetricKey()))
                    throw new Exception("setAes256SymmetricKey() check failed.");

                generateAes256SymmetricKey();
                var key = getAes256SymmetricKey();
                if (byteArraysAreEqual(testkey, key))
                    throw new Exception("generateAes256SymmetricKey() did not generate anything.");

                var keyEncrypted = encryptAes256SymmetricKeyWithPublicKey();
                if (byteArraysAreEqual(keyEncrypted, key))
                    throw new Exception("encryptAes256SymmetricKeyWithPublicKey() did not encrypt anything.");

                decryptAes256SymmetricKeyWithPrivateKey(keyEncrypted);
                var keyDecrypted = getAes256SymmetricKey();
                if (!byteArraysAreEqual(keyDecrypted, key))
                    throw new Exception("encryptAes256SymmetricKeyWithPublicKey() / decryptAes256SymmetricKeyWithPublicKey() check failed.");

                byte[] data = utf8.GetBytes(
                    "Let the public website generate a random key with generateAes256SymmetricKey(). " +
                    "Transfer generated key with encryptAes256SymmetricKeyWithPublicKey() to the private side. " +
                    "Use decryptAes256SymmetricKeyWithPrivateKey() on the private side. " +
                    "Both sides now have the same generated symmetric key. " +
                    "" +
                    "Test sending some data using aes-256 symmetric encryption. " +
                    "Transport both iv (Initialization Vector) and encrypted to the other side.");
                var dataEncrypted = encryptWithAes256AndSymmetricKey(data);
                if (byteArraysAreEqual(dataEncrypted.encrypted, data))
                    throw new Exception("encryptWithAes256AndSymmetricKey() did not encrypt anything.");

                var dataDecrypted = decryptWithAes256AndSymmetricKey(dataEncrypted);
                if (!byteArraysAreEqual(dataDecrypted, data))
                    throw new Exception("encryptWithAes256AndSymmetricKey() / decryptWithAes256AndSymmetricKey() check failed.");
            }
            finally
            {
                if (null != savedKey)
                    setAes256SymmetricKey(savedKey);
                else
                    clearAes256SymmetricKey();
            }
        }

        public class SignatureOptions
        {
            public HashAlgorithmName algorithm = HashAlgorithmName.SHA256;
        }

        public byte[] createSignatureWithPrivateKey(byte[] data, SignatureOptions options = null)
        {
            HashAlgorithmName halg = (options != null ? options.algorithm : HashAlgorithmName.SHA256);

            if (privateKey == null) throw new Exception("private key is missing");

            var signature = privateKey.SignData(data, halg, RSASignaturePadding.Pkcs1);
            if (!verifySignatureWithPublicKey(data, signature, options)) throw new Exception("verify failed");

            return signature;
        }

        public bool verifySignatureWithPublicKey(byte[] data, byte[] signature, SignatureOptions options = null)
        {
            HashAlgorithmName halg = (options != null ? options.algorithm : HashAlgorithmName.SHA256);

            if (publicKey == null) throw new Exception("public key is missing");

            return publicKey.VerifyData(data, signature, halg, RSASignaturePadding.Pkcs1);
        }

        public class EncryptOptions
        {
            public RSAEncryptionPadding padding = RSAEncryptionPadding.OaepSHA1;
        }
        public byte[] encryptWithPublicKey(byte[] data, EncryptOptions options = null)
        {
            RSAEncryptionPadding padding = (options != null ? options.padding : RSAEncryptionPadding.OaepSHA1);

            if (publicKey == null) throw new Exception("public key is missing");

            return publicKey.Encrypt(data, padding);
        }

        public byte[] decryptWithPrivateKey(byte[] data, EncryptOptions options = null)
        {
            RSAEncryptionPadding padding = (options != null ? options.padding : RSAEncryptionPadding.OaepSHA1);

            if (privateKey == null) throw new Exception("private key is missing");

            return privateKey.Decrypt(data, padding);
        }

        public void generateAes256SymmetricKey()
        {
            var rngCsp = new RNGCryptoServiceProvider();

            aes256SymmetricKey = new byte[32];
            rngCsp.GetBytes(aes256SymmetricKey);
        }

        public void clearAes256SymmetricKey()
        {
            aes256SymmetricKey = null;
        }

        public bool issetAes256SymmetricKey()
        {
            try
            {
                getAes256SymmetricKey();

                return true;
            }
            catch
            {
                return false;
            }

        }

        public byte[] getAes256SymmetricKey()
        {
            if (aes256SymmetricKey == null)
                throw new Exception("Use generateAes256SymmetricKey() or decryptAes256SymmetricKeyWithPrivateKey() first.");

            if (32 != aes256SymmetricKey.Length)
                throw new Exception("aes256SymmetricKey must have length of 32 bytes, but is " + aes256SymmetricKey.Length + " bytes.");

            return aes256SymmetricKey;
        }

        public void setAes256SymmetricKey(byte[] symmetricKey)
        {
            if (symmetricKey == null)
                throw new Exception("symmetricKey must not be null.");

            if (32 != symmetricKey.Length)
                throw new Exception("symmetricKey must have length of 32 bytes, but is " + symmetricKey.Length + " bytes.");

            aes256SymmetricKey = symmetricKey;
        }

        public byte[] encryptAes256SymmetricKeyWithPublicKey()
        {
            if (null == aes256SymmetricKey)
                throw new Exception("generateAes256SymmetricKey() first.");

            byte[] data = new byte[128];

            var rngCsp = new RNGCryptoServiceProvider();
            rngCsp.GetBytes(data, 0, 32); // 32 bytes

            Array.Copy(aes256SymmetricKey, 0, data, 32, aes256SymmetricKey.Length); // 32 bytes

            using (var sha1 = new SHA1Managed())
            {
                byte[] hash = sha1.ComputeHash(aes256SymmetricKey);
                Array.Copy(hash, 0, data, 64, hash.Length); // 20 bytes
            }

            using (var md5 = new MD5CryptoServiceProvider())
            {
                byte[] hash = md5.ComputeHash(aes256SymmetricKey);
                Array.Copy(hash, 0, data, 84, hash.Length); // 16 bytes
            }

            rngCsp.GetBytes(data, 100, 28); // 28 bytes

            return encryptWithPublicKey(data);
        }

        public void decryptAes256SymmetricKeyWithPrivateKey(byte[] encryptedAes256SymmetricKey)
        {
            byte[] decrypted = decryptWithPrivateKey(encryptedAes256SymmetricKey);
            if (decrypted.Length < 128)
                throw new Exception("decrypted size is less than 128.");

            byte[] key = new byte[32];
            Array.Copy(decrypted, 32, key, 0, 32);

            byte[] key_sha1 = new byte[20];
            Array.Copy(decrypted, 64, key_sha1, 0, 20);

            byte[] key_md5 = new byte[16];
            Array.Copy(decrypted, 84, key_md5, 0, 16);

            using (var sha1 = new SHA1Managed())
            {
                byte[] hash = sha1.ComputeHash(key);
                if (!byteArraysAreEqual(hash, key_sha1))
                    throw new Exception("decrypted sha1 does not match.");
            }

            using (var md5 = new MD5CryptoServiceProvider())
            {
                byte[] hash = md5.ComputeHash(key);
                if (!byteArraysAreEqual(hash, key_md5))
                    throw new Exception("decrypted md5 does not match.");
            }

            aes256SymmetricKey = key;
        }

        public class AesEncryptOptions
        {
            public bool sha256Prefixed = false;
        }

        public class AesEncrypted
        {
            public byte[] iv = null;
            public byte[] encrypted = null;
        }
        public AesEncrypted encryptWithAes256AndSymmetricKey(byte[] data, AesEncryptOptions options = null)
        {
            using (var aes = Aes.Create())
            {
                aes.Mode = CipherMode.CBC;
                aes.Padding = PaddingMode.PKCS7;
                aes.Key = aes256SymmetricKey;
                aes.GenerateIV();

                using (var encryptor = aes.CreateEncryptor())
                {
                    byte[] encrypted;
                    if (options != null && options.sha256Prefixed)
                    {
                        var encryptedHash = new byte[32];
                        using (var sha256 = new SHA256Managed())
                        {
                            var dataSha256 = sha256.ComputeHash(data);
                            if (dataSha256.Length != 32)
                                throw new Exception("sha256 must produce 32 bytes hash, but produced " + dataSha256.Length + " bytes.");

                            encryptor.TransformBlock(dataSha256, 0, 32, encryptedHash, 0);
                        }

                        var encryptedData = encryptor.TransformFinalBlock(data, 0, data.Length);

                        encrypted = new byte[encryptedHash.Length + encryptedData.Length];
                        Array.Copy(encryptedHash, 0, encrypted, 0, 32);
                        Array.Copy(encryptedData, 0, encrypted, 32, encryptedData.Length);
                    }
                    else
                    {
                        encrypted = encryptor.TransformFinalBlock(data, 0, data.Length);
                    }

                    return new AesEncrypted()
                    {
                        iv = aes.IV,
                        encrypted = encrypted,
                    };
                }
            }
        }

        public byte[] decryptWithAes256AndSymmetricKey(AesEncrypted encrypted, AesEncryptOptions options = null)
        {
            return decryptWithAes256AndSymmetricKey(encrypted.iv, encrypted.encrypted, options);
        }

        public byte[] decryptWithAes256AndSymmetricKey(byte[] iv, byte[] encrypted, AesEncryptOptions options = null)
        {
            using (var aes = Aes.Create())
            {
                aes.Mode = CipherMode.CBC;
                aes.Padding = PaddingMode.PKCS7;
                aes.Key = aes256SymmetricKey;
                aes.IV = iv;

                byte[] data;
                using (var decryptor = aes.CreateDecryptor())
                {
                    data = decryptor.TransformFinalBlock(encrypted, 0, encrypted.Length);
                }

                if (options != null && options.sha256Prefixed)
                {
                    if (data.Length < 32)
                        throw new Exception("sha256 prefixed data must be at least 32 bytes, but is " + data.Length + " bytes.");
                    var dataSha256 = new byte[32];
                    Array.Copy(data, 0, dataSha256, 0, 32);

                    var dataData = new byte[data.Length - 32];
                    Array.Copy(data, 32, dataData, 0, dataData.Length);
                    data = dataData;

                    using (var sha256 = new SHA256Managed())
                    {
                        var compareSha256 = sha256.ComputeHash(data);
                        if (dataSha256.Length != 32)
                            throw new Exception("sha256 must produce 32 bytes hash, but produced " + dataSha256.Length + " bytes.");

                        for (var i = 0; i < 32; i++)
                        {
                            if (compareSha256[i] != dataSha256[i])
                                throw new Exception("Decrypted prefixed sha256 does not match.");
                        }
                    }
                }

                return data;
            }
        }

        //
        // PRIVATES
        //

        public bool byteArraysAreEqual(byte[] a1, byte[] a2)
        {
            if ((a1 == null) && (a2 == null))
            {
                return true;
            }

            if ((a1 == null) || (a2 == null))
            {
                return false;
            }

            if (a1.Length != a2.Length)
            {
                return false;
            }

            for (int i = 0; i < a1.Length; i++)
            {
                if (a1[i] != a2[i])
                {
                    return false;
                }
            }

            return true;
        }

        private byte[] getDerBytesFromPem(string pem, string start, string end)
        {
            // Replacement for win32 CryptStringToBinaryW()

            // START base64-encoded END
            var p1 = pem.IndexOf(start);
            if (p1 < 0) throw new Exception("Start " + start + " not found.");
            p1 += start.Length;

            var p2 = pem.IndexOf(end, p1);
            if (p2 < 0) throw new Exception("End " + end + " not found.");
            if (p2 == p1) throw new Exception("Nothing between start and end.");

            var base64 = pem.Substring(p1, p2 - p1);

            /* Remove whitespace.
             * 
             * You can use either a character array or a string array to specify zero or more delimiting characters or strings. 
             * If no delimiting characters are specified, the string is split at white-space characters.
             */
            base64 = string.Join("", base64.Split(null as string[], StringSplitOptions.RemoveEmptyEntries));
            if (string.IsNullOrEmpty(base64)) throw new Exception("Nothing between start and end.");

            return Convert.FromBase64String(base64);
        }

        private const string RsaOid = "1.2.840.113549.1.1.1";
        private void loadPublicKey(string pemPublicKey)
        {
            const string pemStart = "-----BEGIN PUBLIC KEY-----"; // SubjectPublicKeyInfo
            const string pemEnd = "-----END PUBLIC KEY-----";

            publicKey = null;
            if (pemPublicKey == null) return;

            byte[] derBytes = getDerBytesFromPem(pemPublicKey, pemStart, pemEnd);

            // Decode SubjectPublicKeyInfo into a PKCS#1 RSAPublicKey
            using (var keyBlobHandle = NativeMethods.call_CryptDecodeObjectEx(derBytes, NativeMethods.X509_PUBLIC_KEY_INFO))
            {
                NativeMethods.CERT_PUBLIC_KEY_INFO certInfo = keyBlobHandle.getStruct<NativeMethods.CERT_PUBLIC_KEY_INFO>();
                if (certInfo.Algorithm.pszObjId != RsaOid)
                {
                    throw new Exception("Not a RSA public key.");
                }

                // Decode the RSA public key into CSP blob.
                using (var RSAPublicKeyHandle = new NativeMethods.LocalAllocHandle(
                          certInfo.PublicKey.pbData, certInfo.PublicKey.cbData,
                          NativeMethods.LocalAllocHandle.Ownership.NotOwned_DoNotFree))
                {
                    using (var cspBlobHandle = NativeMethods.call_CryptDecodeObjectEx(RSAPublicKeyHandle, NativeMethods.RSA_CSP_PUBLICKEYBLOB))
                    {
                        publicKey = new RSACryptoServiceProvider();
                        publicKey.ImportCspBlob(cspBlobHandle.getBytes());
                    }
                }
            }
        }

        private void loadPrivateKey(string pemPrivateKey)
        {
            const string pemStart = "-----BEGIN PRIVATE KEY-----";
            const string pemEnd = "-----END PRIVATE KEY-----";

            privateKey = null;
            if (pemPrivateKey == null) return;

            if (publicKey == null) throw new Exception("The public key must also be provided, when providing the private key.");

            // Decode 
            byte[] derBytes = getDerBytesFromPem(pemPrivateKey, pemStart, pemEnd);
            using (var keyBlobHandle = NativeMethods.call_CryptDecodeObjectEx(derBytes, NativeMethods.PKCS_PRIVATE_KEY_INFO))
            {
                NativeMethods.CRYPT_PRIVATE_KEY_INFO certInfo = keyBlobHandle.getStruct<NativeMethods.CRYPT_PRIVATE_KEY_INFO>();
                if (certInfo.Algorithm.pszObjId != RsaOid)
                {
                    throw new Exception("Not a RSA private key.");
                }

                // Decode into CSP blob.
                using (var RSAPublicKeyHandle = new NativeMethods.LocalAllocHandle(
                          certInfo.pbPrivateKey, certInfo.cbPrivateKey,
                          NativeMethods.LocalAllocHandle.Ownership.NotOwned_DoNotFree))
                {
                    using (var cspBlobHandle = NativeMethods.call_CryptDecodeObjectEx(RSAPublicKeyHandle, NativeMethods.PKCS_RSA_PRIVATE_KEY))
                    {
                        privateKey = new RSACryptoServiceProvider();
                        privateKey.ImportCspBlob(cspBlobHandle.getBytes());
                    }
                }
            }
        }

        private static class NativeMethods
        {
            public const uint X509_ASN_ENCODING = 0x00000001;
            public const uint PKCS_7_ASN_ENCODING = 0x00010000;

            public const uint X509_PUBLIC_KEY_INFO = 8;
            public const uint PKCS_PRIVATE_KEY_INFO = 44;
            public const uint PKCS_ENCRYPTED_PRIVATE_KEY_INFO = 45;

            public const uint RSA_CSP_PUBLICKEYBLOB = 19;
            public const uint PKCS_RSA_PRIVATE_KEY = 43;

            [StructLayout(LayoutKind.Sequential)]
            public struct CRYPT_ALGORITHM_IDENTIFIER
            {
                [MarshalAs(UnmanagedType.LPStr)] public string pszObjId;

                // CRYPT_OBJID_BLOB
                public int cbData;
                public IntPtr pbData;
            }

            [StructLayout(LayoutKind.Sequential)]
            public struct CRYPT_BIT_BLOB
            {
                public uint cbData;
                public IntPtr pbData;
                public uint cUnusedBits;
            }

            [StructLayout(LayoutKind.Sequential)]
            public struct CERT_PUBLIC_KEY_INFO
            {
                public CRYPT_ALGORITHM_IDENTIFIER Algorithm;
                public CRYPT_BIT_BLOB PublicKey;
            }

            [StructLayout(LayoutKind.Sequential)]
            public struct CRYPT_PRIVATE_KEY_INFO
            {
                public uint Version;
                public CRYPT_ALGORITHM_IDENTIFIER Algorithm;

                // CRYPT_DER_BLOB PrivateKey
                public uint cbPrivateKey;
                public IntPtr pbPrivateKey;

                // PCRYPT_ATTRIBUTES pAttributes
                public IntPtr pAttributes;
            }

            [DllImport("crypt32.dll", SetLastError = true)]
            [return: MarshalAs(UnmanagedType.Bool)]
            public static extern bool CryptDecodeObjectEx(
                       uint dwCertEncodingType,
                       uint lpszStructType,
                       IntPtr pbEncoded,
                       uint cbEncoded,
                       uint dwFlags,
                       IntPtr pDecodePara,
                       IntPtr pvStructInfo,
                       ref uint pcbStructInfo);

            public static LocalAllocHandle call_CryptDecodeObjectEx(byte[] derBytes, uint derBytesType)
            {
                using (var derBytesHandle = new LocalAllocHandle(derBytes))
                {
                    return call_CryptDecodeObjectEx(derBytesHandle, derBytesType);
                }
            }

            public static LocalAllocHandle call_CryptDecodeObjectEx(LocalAllocHandle derBytesHandle, uint derBytesType)
            {
                const uint lpszStructType = X509_ASN_ENCODING | PKCS_7_ASN_ENCODING;

                uint keyBlobSize = 0;
                bool result = CryptDecodeObjectEx(
                    lpszStructType,
                    derBytesType,
                    derBytesHandle.handle,
                    derBytesHandle.size,
                    0,
                    IntPtr.Zero,
                    IntPtr.Zero,
                    ref keyBlobSize);
                int error = Marshal.GetLastWin32Error();
                if (!result)
                    throw new Exception("CryptDecodeObjectEx() get size failed: " + error + ".");

                var keyBlobHandle = new LocalAllocHandle(keyBlobSize);
                try
                {
                    result = CryptDecodeObjectEx(
                        lpszStructType,
                        derBytesType,
                        derBytesHandle.handle,
                        derBytesHandle.size,
                        0,
                        IntPtr.Zero,
                        keyBlobHandle.handle,
                        ref keyBlobSize);
                    error = Marshal.GetLastWin32Error();
                    if (!result)
                    {
                        throw new Exception("CryptDecodeObjectEx() failed: " + error + ".");
                    }
                }
                catch
                {
                    keyBlobHandle.Dispose();
                    throw;
                }

                return keyBlobHandle;
            }

            public sealed class LocalAllocHandle : IDisposable
            {
                /*
                AllocHGlobal is one of two memory allocation methods in the Marshal class. (Marshal.AllocCoTaskMem is the other.) 
                This method exposes the Win32 LocalAlloc function from Kernel32.dll.
                */

                public enum Ownership { Owned_FreeOnDispose, NotOwned_DoNotFree }

                public IntPtr handle { get; private set; }
                public uint size { get; private set; }

                private Ownership _ownership;

                public LocalAllocHandle(IntPtr handle, uint size, Ownership ownership)
                {
                    this.handle = handle;
                    this.size = size;
                    this._ownership = ownership;
                }

                public LocalAllocHandle(uint size)
                {
                    this.handle = Marshal.AllocHGlobal((int)size);
                    this.size = size;
                    this._ownership = Ownership.Owned_FreeOnDispose;
                }

                public LocalAllocHandle(byte[] data)
                {
                    this.handle = Marshal.AllocHGlobal(data.Length);
                    this.size = (uint)data.Length;
                    this._ownership = Ownership.Owned_FreeOnDispose;

                    Marshal.Copy(data, 0, handle, data.Length);
                }

                public byte[] getBytes()
                {
                    byte[] result = new byte[size];

                    Marshal.Copy(handle, result, 0, (int)size);

                    return result;
                }

                public T getStruct<T>()
                {
                    T result = Marshal.PtrToStructure<T>(handle);

                    return result;
                }

                public void Dispose()
                {
                    if (handle != IntPtr.Zero)
                    {
                        if (_ownership == Ownership.Owned_FreeOnDispose)
                            Marshal.FreeHGlobal(handle);
                        handle = IntPtr.Zero;
                        size = 0;
                    }
                }

                ~LocalAllocHandle()
                {
                    Dispose();
                }
            }
        }
    }
}
