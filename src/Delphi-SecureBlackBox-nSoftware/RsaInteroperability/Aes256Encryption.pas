unit Aes256Encryption;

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

interface
uses SysUtils,
     sbxConstants, sbxTypes, sbxCryptoKeyManager, sbxSymmetricCrypto;

type TAes256Encryption = class
private
    FSymmetricKey : TsbxCryptoKeyManager;

public
    constructor Create(aes256SymmetricKey : TBytes = nil);
    destructor Destroy(); override;

    procedure generateAes256SymmetricKey();
    procedure clearAes256SymmetricKey();
    function issetAes256SymmetricKey() : boolean;
    function getAes256SymmetricKey() : TBytes;
    procedure setAes256SymmetricKey(aes256SymmetricKey : TBytes);

    function encrypt_Cbc_Pkcs7Padding(data : TBytes; var iv : TBytes; sha256Prefixed : boolean) : TBytes;
    function decrypt_Cbc_Pkcs7Padding(iv : TBytes; encrypted : TBytes; sha256Prefixed : boolean) : TBytes;
end;

implementation
uses WinRandomBytes, System.Hash;

constructor TAes256Encryption.Create(aes256SymmetricKey : TBytes = nil);
begin
    if (Length(aes256SymmetricKey) > 0) then
        setAes256SymmetricKey(aes256SymmetricKey)
    else
        clearAes256SymmetricKey();
end;

destructor TAes256Encryption.Destroy();
begin
    if Assigned(FSymmetricKey) then FreeAndNil(FSymmetricKey);

    inherited;
end;

procedure TAes256Encryption.generateAes256SymmetricKey();
begin
    setAes256SymmetricKey(OSWinRandomBytes(32));
end;

procedure TAes256Encryption.clearAes256SymmetricKey();
begin
    if Assigned(FSymmetricKey) then FreeAndNil(FSymmetricKey);
end;

function TAes256Encryption.issetAes256SymmetricKey() : boolean;
begin
    Result := Assigned(FSymmetricKey);
end;

function TAes256Encryption.getAes256SymmetricKey() : TBytes;
begin
    if not Assigned(FSymmetricKey) then
        raise Exception.Create('aes256SymmetricKey is not assigned');

    Result := FSymmetricKey.Key.Value;
    if (Length(Result) <> 32) then
        raise Exception.Create('aes256SymmetricKey must have length of 32 bytes, but is '+IntToStr(Length(Result))+' bytes.');
end;

procedure TAes256Encryption.setAes256SymmetricKey(aes256SymmetricKey : TBytes);
begin
    if (Length(aes256SymmetricKey) <> 32) then
        raise Exception.Create('aes256SymmetricKey must have length of 32 bytes, but is '+IntToStr(Length(aes256SymmetricKey))+' bytes.');

    if Assigned(FSymmetricKey) then FreeAndNil(self.FSymmetricKey);

    FSymmetricKey := TsbxCryptoKeyManager.Create(nil);
    try
        FSymmetricKey.ImportBytes(aes256SymmetricKey, kffDER, 'AES256', '', '', ktSecret, '');
    except
        FreeAndNil(FSymmetricKey);
        raise;
    end;
end;

function TAes256Encryption.encrypt_Cbc_Pkcs7Padding(data : TBytes; var iv : TBytes; sha256Prefixed : boolean) : TBytes;
var Crypto: TSBxSymmetricCrypto;
    dataPrefixed: TBytes;
    sha256 : THashSha2; //sha256 produces 256 bits output (32 bytes)
    dataSha256 : TBytes;
begin
    if not Assigned(FSymmetricKey) then
        raise Exception.Create('aes256SymmetricKey is not assigned');

    if (Length(iv) > 0) then
        begin
            if (Length(iv) <> 16) then
                raise Exception.Create('IV must have length 16, but ' + IntToStr(Length(iv)) + ' bytes were provided.');
        end
    else
        begin
            iv := OSWinRandomBytes(16);
        end;

    Crypto := TSBxSymmetricCrypto.Create(nil);
    try
        FSymmetricKey.Key.IV := iv;

        Crypto.EncryptionAlgorithm := 'AES256';
        Crypto.Mode := scmCBC;
        Crypto.Padding := scpPKCS5; // Standard PKCS5 (sometimes also referred to as PKCS7) padding
        Crypto.Key := FSymmetricKey.Key; // FSymmetricKey.Key.Key and FSymmetricKey.Key.IV
        Crypto.InputEncoding := cetBinary;
        Crypto.OutputEncoding := cetBinary;

        if (sha256Prefixed) then
            begin
                sha256 := THashSha2.Create(THashSha2.TSHA2Version.SHA256);
                sha256.Update(data, Length(data));
                dataSha256 := sha256.HashAsBytes();
                if (Length(dataSha256) <> 32) then
                    raise Exception.Create('sha256 must produce 32 bytes hash, but produced ' + IntToStr(Length(dataSha256)) + ' bytes.');

                SetLength(dataPrefixed, 32 + Length(data));
                Move(dataSha256[0], dataPrefixed[0], 32);
                if (Length(data) > 0) then
                    Move(data[0], dataPrefixed[32], Length(data));

                Result := Crypto.Encrypt(dataPrefixed);
            end
        else
            begin
                Result := Crypto.Encrypt(data);
            end;
    finally
        Crypto.Key := nil;
        FSymmetricKey.Key.IV := nil;
        FreeAndNil(Crypto);
    end;
end;

function TAes256Encryption.decrypt_Cbc_Pkcs7Padding(iv : TBytes; encrypted : TBytes; sha256Prefixed : boolean) : TBytes;
var Crypto: TSBxSymmetricCrypto;
    sha256 : THashSha2; //sha256 produces 256 bits output (32 bytes)
    dataSha256 : TBytes;
    data : TBytes;
    compareSha256 : TBytes;
begin
    if not Assigned(FSymmetricKey) then
        raise Exception.Create('aes256SymmetricKey is not assigned');

    Crypto := TSBxSymmetricCrypto.Create(nil);
    try
        FSymmetricKey.Key.IV := iv;

        Crypto.EncryptionAlgorithm := 'AES256';
        Crypto.Mode := scmCBC;
        Crypto.Padding := scpPKCS5; // Standard PKCS5 (sometimes also referred to as PKCS7) padding
        Crypto.Key := FSymmetricKey.Key; // FSymmetricKey.Key.Key and FSymmetricKey.Key.IV
        Crypto.InputEncoding := cetBinary;
        Crypto.OutputEncoding := cetBinary;

        Result := Crypto.Decrypt(encrypted);

        if (sha256Prefixed) then
            begin
                if (Length(Result) < 32) then
                    raise Exception.Create('sha256 prefixed data must be at least 32 bytes, but is ' + IntToStr(Length(Result)) + ' bytes.');

                SetLength(dataSha256, 32);
                Move(Result[0], dataSha256[0], 32);

                SetLength(data, Length(Result) - 32);
                if (Length(data) > 0) then
                    Move(Result[32], data[0], Length(data));

                sha256 := THashSha2.Create(THashSha2.TSHA2Version.SHA256);
                sha256.Update(data, Length(data));
                compareSha256 := sha256.HashAsBytes();
                if (Length(compareSha256) <> 32) then
                    raise Exception.Create('sha256 must produce 32 bytes hash, but produced ' + IntToStr(Length(compareSha256)) + ' bytes.');

                if not CompareMem(@compareSha256[0], @dataSha256[0], 32) then
                    raise Exception.Create('Decrypted prefixed sha256 does not match.');

                Result := data;
            end;
    finally
        Crypto.Key := nil;
        FSymmetricKey.Key.IV := nil;
        FreeAndNil(Crypto);
    end;
end;

end.
