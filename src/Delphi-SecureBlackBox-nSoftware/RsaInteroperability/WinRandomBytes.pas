unit WinRandomBytes;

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
uses SysUtils;

{ Return requested TBytes or raise an Exception }
function OSWinRandomBytes(Length: cardinal) : TBytes;

implementation
uses Windows;

type HCRYPTPROV = pointer;
type TCryptAcquireContextA = function(var phProv: HCRYPTPROV; pszContainer: PAnsiChar; pszProvider: PAnsiChar; dwProvType: DWORD; dwFlags: DWORD): BOOL; stdcall;
type TCryptGenRandom = function(hProv: HCRYPTPROV; dwLen: DWORD; pbBuffer: Pointer): BOOL; stdcall;
type TCryptReleaseContext = function(hProv: HCRYPTPROV; dwFlags: DWORD): BOOL; stdcall;

const PROV_RSA_FULL = 1;
const CRYPT_VERIFYCONTEXT = $F0000000;

var AdvApiLoaded: boolean;
var AdvApiHandle: HModule;
var CryptAcquireContextA : TCryptAcquireContextA;
var CryptGenRandom : TCryptGenRandom;
var CryptReleaseContext : TCryptReleaseContext;

function LoadAdvApi() : boolean;
begin
    if not AdvApiLoaded then
        begin
            AdvApiLoaded := true;

            AdvApiHandle := LoadLibrary('advapi32.dll');
            if AdvApiHandle <> 0 then
                begin
                    CryptAcquireContextA := GetProcAddress(AdvApiHandle,'CryptAcquireContextA');
                    CryptGenRandom := GetProcAddress(AdvApiHandle,'CryptGenRandom');
                    CryptReleaseContext := GetProcAddress(AdvApiHandle,'CryptReleaseContext');
                end;
        end;

    Result := Assigned(CryptAcquireContextA) and Assigned(CryptGenRandom) and Assigned(CryptReleaseContext);
end;

function OSWinRandomBytes(Length: cardinal) : TBytes;
var hProv : HCRYPTPROV;
begin
    if not LoadAdvApi() then
        begin
            raise Exception.Create('Error loading advapi32.dll');
        end;

    hProv := nil;
    if not CryptAcquireContextA(hProv,
                                nil,
                                nil,
                                PROV_RSA_FULL,
                                CRYPT_VERIFYCONTEXT) then
        begin
            RaiseLastOSError();
        end;

    try
        SetLength(Result, Length);

        if not CryptGenRandom(hProv, Length, @Result[0]) then
            begin
                RaiseLastOSError();
            end;
    finally
        CryptReleaseContext(hProv, 0);
    end;
end;

begin
    AdvApiLoaded := false;
    AdvApiHandle := 0;
    CryptAcquireContextA := nil;
    CryptGenRandom := nil;
    CryptReleaseContext := nil;
end.
