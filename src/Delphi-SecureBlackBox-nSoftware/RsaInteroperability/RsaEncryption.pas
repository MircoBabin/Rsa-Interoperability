unit RsaEncryption;

{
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
}

{
Version: 26 june 2026
}

interface
uses SysUtils,
     Aes256Encryption,
     sbxConstants, sbxTypes, sbxCryptoKeyManager, sbxPublicKeyCrypto;

type TRsaEncryption = class
private
    FPublicKey : TsbxCryptoKeyManager;
    FPrivateKey : TsbxCryptoKeyManager;
    aes256Encryption : TAes256Encryption;

    procedure loadPublicKey(pemPublicKey : TBytes);
    procedure loadPrivateKey(pemPrivateKey : TBytes; privateKeyPassword : string);
public
    constructor Create(pemPublicKey : TBytes; pemPrivateKey : TBytes = nil; privateKeyPassword : string = '');
    destructor Destroy(); override;

    procedure TestPrivateKey();

    function createSignatureWithPrivateKey(data : TBytes) : TBytes;
    function verifySignatureWithPublicKey(data : TBytes; signature : TBytes) : boolean;

    function encryptWithPublicKey(data : TBytes) : TBytes;
    function decryptWithPrivateKey(encrypted : TBytes) : TBytes;

    procedure generateAes256SymmetricKey();
    procedure clearAes256SymmetricKey();
    function issetAes256SymmetricKey() : boolean;
    function getAes256SymmetricKey() : TBytes;
    procedure setAes256SymmetricKey(aes256SymmetricKey : TBytes);

    function encryptAes256SymmetricKeyWithPublicKey() : TBytes;
    procedure decryptAes256SymmetricKeyWithPrivateKey(encryptedAes256SymmetricKey : TBytes);

    function encryptWithAes256AndSymmetricKey(data : TBytes; out iv : TBytes) : TBytes;
    function decryptWithAes256AndSymmetricKey(iv : TBytes; encrypted : TBytes) : TBytes;
end;

implementation
uses UTF8NoBOMEncoding, WinRandomBytes, System.Hash;

constructor TRsaEncryption.Create(pemPublicKey : TBytes; pemPrivateKey : TBytes = nil; privateKeyPassword : string = '');
begin
    FPublicKey := nil;
    FPrivateKey := nil;
    aes256Encryption := TAes256Encryption.Create();

    try
        loadPublicKey(pemPublicKey);
        loadPrivateKey(pemPrivateKey, privateKeyPassword);
    except
        if Assigned(FPublicKey) then FreeAndNil(FPublicKey);
        if Assigned(FPrivateKey) then FreeAndNil(FPrivateKey);
        if Assigned(aes256Encryption) then FreeAndNil(aes256Encryption);
        raise;
    end;
end;

destructor TRsaEncryption.Destroy();
begin
    if Assigned(FPublicKey) then FreeAndNil(FPublicKey);
    if Assigned(FPrivateKey) then FreeAndNil(FPrivateKey);
    if Assigned(aes256Encryption) then FreeAndNil(aes256Encryption);

    inherited;
end;


procedure TRsaEncryption.loadPublicKey(pemPublicKey : TBytes);
begin
    if Assigned(FPublicKey) then FreeAndNil(FPublicKey);

    if (Length(pemPublicKey) = 0) then Exit;

    FPublicKey := TsbxCryptoKeyManager.Create(nil);
    try
        FPublicKey.ImportBytes(pemPublicKey, kffPEM, '', '', '', ktPublic, '');
    except
        FreeAndNil(FPublicKey);
        raise;
    end;
end;

procedure TRsaEncryption.loadPrivateKey(pemPrivateKey : TBytes; privateKeyPassword : string);
begin
    if Assigned(FPrivateKey) then FreeAndNil(FPrivateKey);

    if (Length(pemPrivateKey) = 0) then Exit;

    FPrivateKey := TsbxCryptoKeyManager.Create(nil);
    try
        FPrivateKey.ImportBytes(pemPrivateKey, kffPEM, '', '', '', ktSecret, privateKeyPassword);
    except
        FreeAndNil(FPrivateKey);
        raise;
    end;
end;

procedure TRsaEncryption.testPrivateKey();
var savedKey : TBytes;
    key12345678901234567890123456789012 : TBytes;
    tmp : TBytes;
    key : TBytes;
    keyEncrypted : TBytes;
    data : TBytes;
    dataEncrypted : TBytes;
    iv : TBytes;

    UTF8NoBomEncoding : TUTF8NoBOMEncoding;
begin
    if not Assigned(FPrivateKey) then
        raise Exception.Create('Private key is missing.');

    UTF8NoBOMEncoding := TUTF8NoBOMEncoding.Create();
    try
        createSignatureWithPrivateKey(UTF8NoBomEncoding.GetBytes('Test if private key and public key are a valid keypair: '+FormatDateTime('yyyymmddhhnnss', Now())));

        if (issetAes256SymmetricKey()) then
            savedKey := getAes256SymmetricKey()
        else
            savedKey := nil;
        try
            key12345678901234567890123456789012 := UTF8NoBomEncoding.GetBytes('12345678901234567890123456789012');
            setAes256SymmetricKey(key12345678901234567890123456789012);
            tmp := getAes256SymmetricKey();
            if not CompareMem(@key12345678901234567890123456789012[0], @tmp[0], 32) then
                raise Exception.Create('setAes256SymmetricKey() check failed.');

            generateAes256SymmetricKey();
            key := getAes256SymmetricKey();
            if CompareMem(@key12345678901234567890123456789012[0], @key[0], 32) then
                raise Exception.Create('generateAes256SymmetricKey() did not generate anything.');

            keyEncrypted := encryptAes256SymmetricKeyWithPublicKey();
            if ((Length(keyEncrypted) = 32) and
                (CompareMem(@keyEncrypted[0], @key[0], 32))) then
                raise Exception.Create('generateAes256SymmetricKey() did not generate anything.');

            clearAes256SymmetricKey();
            decryptAes256SymmetricKeyWithPrivateKey(keyEncrypted);
            tmp := getAes256SymmetricKey();
            if ((Length(tmp) <> 32) or
                (not CompareMem(@tmp[0], @key[0], 32))) then
                raise Exception.Create('encryptAes256SymmetricKeyWithPublicKey() / decryptAes256SymmetricKeyWithPublicKey() check failed.');

            data := UTF8NoBomEncoding.GetBytes(
                'Let the public website generate a random key with generateAes256SymmetricKey(). '+
                'Transfer generated key with encryptAes256SymmetricKeyWithPublicKey() to the private side. '+
                'Use decryptAes256SymmetricKeyWithPrivateKey() on the private side. '+
                'Both sides now have the same generated symmetric key. '+
                ''+
                'Test sending some data using aes-256 symmetric encryption. '+
                'Transport both iv (Initialization Vector) and encrypted to the other side.');
            dataEncrypted := encryptWithAes256AndSymmetricKey(data, {out} iv);
            if ((Length(dataEncrypted) = Length(data)) and
                (CompareMem(@dataEncrypted[0], @data[0], Length(data)))) then
                raise Exception.Create('encryptWithAes256AndSymmetricKey() did not encrypt anything.');

            tmp := decryptWithAes256AndSymmetricKey(iv, dataEncrypted);
            if ((Length(tmp) <> Length(data)) or
                (not CompareMem(@tmp[0], @data[0], Length(data)))) then
                raise Exception.Create('encryptWithAes256AndSymmetricKey() / decryptWithAes256AndSymmetricKey() check failed.');
        finally
            if Length(savedKey) > 0 then
                setAes256SymmetricKey(savedKey)
            else
                clearAes256SymmetricKey();
        end;
    finally
        FreeAndNil(UTF8NoBOMEncoding);
    end;
end;

function TRsaEncryption.createSignatureWithPrivateKey(data : TBytes) : TBytes;
var Crypto : TsbxPublicKeyCrypto;
begin
    if not Assigned(FPrivateKey) then
        raise Exception.Create('private key is missing');

    Crypto := TsbxPublicKeyCrypto.Create(nil);
    try
        Crypto.HashAlgorithm := 'SHA256';
        Crypto.Key := FPrivateKey.Key;

        Result := Crypto.Sign(data, true);
    finally
        Crypto.Key := nil;
        FreeAndNil(Crypto);
    end;

    if not verifySignatureWithPublicKey(data, Result) then
        raise Exception.Create('verify failed');
end;

function TRsaEncryption.verifySignatureWithPublicKey(data : TBytes; signature : TBytes) : boolean;
var Crypto : TsbxPublicKeyCrypto;
begin
    if not Assigned(FPublicKey) then
        raise Exception.Create('public key is missing');

    Crypto := TsbxPublicKeyCrypto.Create(nil);
    try
        Crypto.HashAlgorithm := 'SHA256';
        Crypto.Key := FPublicKey.Key;

        Crypto.VerifyDetached(data, signature);
        Result := (Crypto.SignatureValidationResult = svtValid);
    finally
        Crypto.Key := nil;
        FreeAndNil(Crypto);
    end;
end;

function TRsaEncryption.encryptWithPublicKey(data : TBytes) : TBytes;
var Crypto : TsbxPublicKeyCrypto;
begin
    if not Assigned(FPublicKey) then
        raise Exception.Create('public key is missing');

    Crypto := TsbxPublicKeyCrypto.Create(nil);
    try
        Crypto.Scheme := 'OAEP'; // OAEP padding using MGF1 with SHA-1 hash
        Crypto.SchemeParams := 'MGFAlgorithm=MGF1;MGFHashAlgorithm=SHA1';

        // paddingLength := 42; // (2 * (hashLengthBits / 8)) + 2             PKCS1 hash is sha1 (160 bits, 20 bytes)
        // KeyLength is Length of FPublicKey in bytes (2048 bits = 256 bytes)
        // maxDataLength := keyLength - paddingLength;
        // if Length(data) > maxDataLength then raise Exception.Create('data length '+IntToStr(Length(data))+' exceeds maximum encryption length of '+IntToStr(maxDataLength)+' bytes ('.IntToStr(keyLength_+' key-length minus '+IntToStr(paddingLength)+'padding-length)');

        Crypto.Key := FPublicKey.Key;
        Crypto.InputEncoding := cetBinary;
        Crypto.OutputEncoding := cetBinary;
        Crypto.HashAlgorithm := 'SHA1';

        Result := Crypto.Encrypt(data);
    finally
        Crypto.Key := nil;
        FreeAndNil(Crypto);
    end;
end;

function TRsaEncryption.decryptWithPrivateKey(encrypted : TBytes) : TBytes;
var Crypto : TsbxPublicKeyCrypto;
begin
    if not Assigned(FPrivateKey) then
        raise Exception.Create('private key is missing');

    Crypto := TsbxPublicKeyCrypto.Create(nil);
    try
        Crypto.Scheme := 'OAEP'; // OAEP padding using MGF1 with SHA-1 hash
        Crypto.SchemeParams := 'MGFAlgorithm=MGF1;MGFHashAlgorithm=SHA1';

        Crypto.Key := FPrivateKey.Key;
        Crypto.InputEncoding := cetBinary;
        Crypto.OutputEncoding := cetBinary;
        Crypto.HashAlgorithm := 'SHA1';

        Result := Crypto.Decrypt(encrypted);
    finally
        Crypto.Key := nil;
        FreeAndNil(Crypto);
    end;
end;

procedure TRsaEncryption.generateAes256SymmetricKey();
begin
    aes256Encryption.generateAes256SymmetricKey();
end;

procedure TRsaEncryption.clearAes256SymmetricKey();
begin
    aes256Encryption.clearAes256SymmetricKey();
end;

function TRsaEncryption.issetAes256SymmetricKey() : boolean;
begin
    Result := aes256Encryption.issetAes256SymmetricKey();
end;

function TRsaEncryption.getAes256SymmetricKey() : TBytes;
begin
    Result := aes256Encryption.getAes256SymmetricKey();
end;

procedure TRsaEncryption.setAes256SymmetricKey(aes256SymmetricKey : TBytes);
begin
    aes256Encryption.setAes256SymmetricKey(aes256SymmetricKey);
end;

function TRsaEncryption.encryptAes256SymmetricKeyWithPublicKey() : TBytes;
var part : TBytes;
    key : TBytes;
    hash : TBytes;
    data : TBytes;
    sha1 : THashSHA1;
    md5 : THashMD5;
begin
    SetLength(data, 128);

    part := OSWinRandomBytes(32);
    Move(part[0], data[0], 32);

    key := aes256Encryption.getAes256SymmetricKey();
    Move(key[0], data[32], 32);

    sha1 := THashSHA1.Create();
    sha1.Update(key, Length(key));
    hash := sha1.HashAsBytes();
    if (Length(hash) <> 20) then
        raise Exception.Create('sha1 must produce 20 bytes hash, but produced ' + IntToStr(Length(hash)) + ' bytes.');
    Move(hash[0], data[64], 20);

    md5 := THashMD5.Create();
    md5.Update(key, Length(key));
    hash := md5.HashAsBytes();
    if (Length(hash) <> 16) then
        raise Exception.Create('md5 must produce 16 bytes hash, but produced ' + IntToStr(Length(hash)) + ' bytes.');
    Move(hash[0], data[84], 16);

    part := OSWinRandomBytes(28);
    Move(part[0], data[100], 28);

    Result := EncryptWithPublicKey(data);
end;

procedure TRsaEncryption.decryptAes256SymmetricKeyWithPrivateKey(encryptedAes256SymmetricKey : TBytes);
var decrypted : TBytes;
    key : TBytes;
    key_sha1 : TBytes;
    key_md5 : TBytes;
    sha1 : THashSHA1;
    md5 : THashMD5;
    hash : TBytes;
begin
    decrypted := DecryptWithPrivateKey(encryptedAes256SymmetricKey);
    if (Length(decrypted) < 128) then
        raise Exception.Create('decrypted size is less than 128.');

    SetLength(key, 32);
    Move(decrypted[32], key[0], 32);

    SetLength(key_sha1, 20);
    Move(decrypted[64], key_sha1[0], 20);

    SetLength(key_md5, 16);
    Move(decrypted[84], key_md5[0], 16);

    sha1 := THashSHA1.Create();
    sha1.Update(key, Length(key));
    hash := sha1.HashAsBytes();
    if not CompareMem(@key_sha1[0], @hash[0], 20) then
        raise Exception.Create('decrypted sha1 does not match.');

    md5 := THashMD5.Create();
    md5.Update(key, Length(key));
    hash := md5.HashAsBytes();
    if not CompareMem(@key_md5[0], @hash[0], 16) then
        raise Exception.Create('decrypted md5 does not match.');

    setAes256SymmetricKey(key);
end;

function TRsaEncryption.encryptWithAes256AndSymmetricKey(data : TBytes; out iv : TBytes) : TBytes;
begin
    iv := nil;
    Result := aes256Encryption.encrypt_Cbc_Pkcs7Padding(data, iv, false);
end;

function TRsaEncryption.decryptWithAes256AndSymmetricKey(iv : TBytes; encrypted : TBytes) : TBytes;
begin
    Result := aes256Encryption.decrypt_Cbc_Pkcs7Padding(iv, encrypted, false);
end;

end.
