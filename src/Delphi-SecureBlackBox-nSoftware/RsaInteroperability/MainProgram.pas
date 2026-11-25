unit MainProgram;

interface

type Main = class
private
    programPath : string;
    publicKeyFilename : string;
    privateKeyFilename : string;
    outputPath : string;

    procedure RetrieveProgramPath(ExecutableFilename : string);
    function CheckRootPath(path : string) : boolean;

    procedure FromWebsite();
    procedure FromPrivateSide();

    procedure FromBcrypt();
public
    constructor Create(ExecutableFilename : string; CmdLine : string);
end;

implementation
Uses SysUtils, IOUtils, RsaEncryption, UTF8NoBOMEncoding, System.NetEncoding, BCryptPasswordHashing;

constructor Main.Create(ExecutableFilename : string; CmdLine : string);
var RootPath : string;
begin
    RetrieveProgramPath(ExecutableFilename);

    // bin\Delphi-SecureBlackBox-nSoftware\Win32\Debug\RsaInteroperability.exe
    RootPath := TPath.Combine(programPath, '..\..\..\..');

    if (not CheckRootPath(RootPath)) then
        raise Exception.Create('Root path not found: ' + RootPath + '.');

    FromWebsite();
    FromPrivateSide();

    FromBcrypt();
end;

procedure Main.RetrieveProgramPath(ExecutableFilename : string);
begin
    programPath := ExtractFileDir(ExecutableFilename);
end;

function Main.CheckRootPath(path : string) : boolean;
var publicKey : string;
    privateKey : string;
    output : string;
begin
    Result := false;

    publicKey := path + '/assets/RsaTestKey/key-public.pem';
    privateKey := path + '/assets/RsaTestKey/key-private.pem';
    output := path + '/Test';

    if ((not FileExists(publicKey)) or (not FileExists(privateKey)) or (not DirectoryExists(output))) then
        Exit;

    publicKeyFilename := publicKey;
    privateKeyFilename := privateKey;
    outputPath := output;

    Result := true;
end;

procedure Main.FromWebsite();
var UTF8NoBomEncoding : TUTF8NoBOMEncoding;
    Base64Encoding : TBase64Encoding; // Don't use TNetEncoding.Base64, because it will encode output in kCharsPerLine (76) character lines, terminated with kLineSeparator (#13#10).
    now : TDateTime;
    rsa : TRsaEncryption;
    msg : TBytes;
    encryptedSymmetricKey : TBytes;
    encryptedIv : TBytes;
    encryptedMsg : TBytes;
    filename : string;
    filedata : string;
begin
    UTF8NoBOMEncoding := nil;
    Base64Encoding := nil;
    rsa := nil;
    try
        UTF8NoBOMEncoding := TUTF8NoBOMEncoding.Create();
        Base64Encoding := TBase64Encoding.Create(0, '');

        now := SysUtils.Now();

        rsa := TRsaEncryption.Create(TFile.ReadAllBytes(publicKeyFilename));

        rsa.generateAes256SymmetricKey();
        encryptedSymmetricKey := rsa.encryptAes256SymmetricKeyWithPublicKey();

        msg := UTF8NoBOMEncoding.GetBytes('Hello from Delphi Secure Black Box (/n Software), ' + FormatDateTime('yyyy"-"mm"-"dd"T"hh":"nn":"ss', now) + '.0000000Z' + '.');
        encryptedMsg := rsa.encryptWithAes256AndSymmetricKey(msg, encryptedIv);

        filename := TPath.Combine(outputPath,
            'from_Delphi_' + FormatDateTime('yyyy"-"mm"-"dd"', now) + '_' + FormatDateTime('hhnnss', now) + '_0000000' + '.encrypted');
        filedata :=
            'encryptedSymmetricKey' + #9 + Base64Encoding.EncodeBytesToString(encryptedSymmetricKey) + #13#10 +
            'encryptedIv' + #9 + Base64Encoding.EncodeBytesToString(encryptedIv) + #13#10 +
            'encryptedMsg' + #9 + Base64Encoding.EncodeBytesToString(encryptedMsg) + #13#10;
        TFile.WriteAllBytes(filename, UTF8NoBOMEncoding.GetBytes(filedata));
    finally
        if Assigned(UTF8NoBOMEncoding) then
            FreeAndNil(UTF8NoBOMEncoding);

        if Assigned(Base64Encoding) then
            FreeAndNil(Base64Encoding);

        if Assigned(rsa) then
            FreeAndNil(rsa);
    end;
end;

procedure Main.FromPrivateSide();
var UTF8NoBomEncoding : TUTF8NoBOMEncoding;
    Base64Encoding : TBase64Encoding; // Don't use TNetEncoding.Base64, because it will encode output in kCharsPerLine (76) character lines, terminated with kLineSeparator (#13#10).
    rsa : TRsaEncryption;
    msg : string;
    encryptedSymmetricKey : TBytes;
    encryptedIv : TBytes;
    encryptedMsg : TBytes;
    filename : string;
    line : string;
    lineparts : TArray<string>;
    name : string;
    value : TBytes;

    tabArray : Array[0..0] of Char;
begin
    UTF8NoBOMEncoding := nil;
    Base64Encoding := nil;
    rsa := nil;
    try
        UTF8NoBOMEncoding := TUTF8NoBOMEncoding.Create();
        Base64Encoding := TBase64Encoding.Create(0, '');

        rsa := TRsaEncryption.Create(TFile.ReadAllBytes(publicKeyFilename), TFile.ReadAllBytes(privateKeyFilename));
        rsa.TestPrivateKey();

        for filename in TDirectory.GetFiles(outputPath) do
        begin
            encryptedSymmetricKey := nil;
            encryptedIv := nil;
            encryptedMsg := nil;

            for line in TFile.ReadAllLines(filename, UTF8NoBOMEncoding) do
            begin
                tabArray[0] := #9;
                lineparts := line.Split(tabArray);

                if (Length(lineparts) = 2)  then
                    begin
                        try
                            name := lineParts[0];
                            value := Base64Encoding.DecodeStringToBytes(Trim(lineParts[1]));

                            if (name = 'encryptedSymmetricKey') then encryptedSymmetricKey := value
                            else if (name = 'encryptedIv') then encryptedIv := value
                            else if (name = 'encryptedMsg') then encryptedMsg := value;
                        except end;
                    end;
            end;

            if (encryptedSymmetricKey <> nil) and (encryptedIv <> nil) and (encryptedMsg <> nil) then
                begin
                    WriteLn(filename);
                    try
                        rsa.decryptAes256SymmetricKeyWithPrivateKey(encryptedSymmetricKey);

                        msg := UTF8NoBOMEncoding.GetString(rsa.decryptWithAes256AndSymmetricKey(encryptedIv, encryptedMsg));
                        WriteLn(msg);
                    except
                        on ex: Exception do
                            begin
                                WriteLn('!!! error: ' + ex.Message);
                            end;
                        else
                            begin
                                WriteLn('!!! error');
                            end;
                    end;

                    WriteLn('');
                end;
        end;
    finally
        if Assigned(UTF8NoBOMEncoding) then
            FreeAndNil(UTF8NoBOMEncoding);

        if Assigned(Base64Encoding) then
            FreeAndNil(Base64Encoding);

        if Assigned(rsa) then
            FreeAndNil(rsa);
    end;
end;

procedure Main.FromBcrypt();
var bcrypt : TBcryptPasswordHashing;
begin
    bcrypt := TBcryptPasswordHashing.Create();
    try
        bcrypt.TestImplementation();
    finally
        FreeAndNil(bcrypt);
    end;
end;

end.
