program RsaInteroperability;

{$APPTYPE CONSOLE}

{$R *.res}

uses
  System.SysUtils,
  Aes256Encryption in 'Aes256Encryption.pas',
  RsaEncryption in 'RsaEncryption.pas',
  WinRandomBytes in 'WinRandomBytes.pas',
  MainProgram in 'MainProgram.pas',
  UTF8NoBOMEncoding in 'UTF8NoBOMEncoding.pas',
  BcryptPasswordHashing in 'BcryptPasswordHashing.pas';

var Main : MainProgram.Main;
begin
    try
        Main := nil;
        try
            {$WARN SYMBOL_PLATFORM OFF}
            Main := MainProgram.Main.Create(ParamStr(0), System.CmdLine);
            {$WARN SYMBOL_PLATFORM ON}
        finally
            if Assigned(Main) then
                Main.Free();
        end;
    except
        on E: Exception do
            Writeln(E.ClassName, ': ', E.Message);
    end;

    WriteLn;
    WriteLn('Press ENTER to exit.');
    ReadLn;
end.
