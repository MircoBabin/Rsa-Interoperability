unit UTF8NoBOMEncoding;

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

type TUTF8NoBOMEncoding = class(TUTF8Encoding)
public
    function GetPreamble(): TBytes; override;
    // function GetBytes(str : string): TBytes;
    // function GetString(bytes : TBytes): string;
end;

implementation

function TUTF8NoBOMEncoding.GetPreamble(): TBytes;
begin
    SetLength(Result, 0);
end;

end.
