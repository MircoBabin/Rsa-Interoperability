using System;
using System.Diagnostics;
using System.IO;
using System.Text;

namespace RsaInteroperability
{
    class Program
    {
        private static string _programPath = null;
        private static string _publicKeyFilename = null;
        private static string _privateKeyFilename = null;
        private static string _outputPath = null;

        private static void RetrieveProgramPath()
        {
            Process me = Process.GetCurrentProcess();
            _programPath = Path.GetFullPath(Path.GetDirectoryName(me.Modules[0].FileName));
        }

        private static bool CheckRootPath(string path)
        {
            string publicKey = Path.Combine(path, "assets", "RsaTestKey", "key-public.pem");
            string privateKey = Path.Combine(path, "assets", "RsaTestKey", "key-private.pem");
            string output = Path.Combine(path, "Test");

            if (!File.Exists(publicKey) || !File.Exists(privateKey) || !Directory.Exists(output)) return false;

            _publicKeyFilename = publicKey;
            _privateKeyFilename = privateKey;
            _outputPath = output;
            return true;

        }

        private static void FromWebsite()
        {
            var now = DateTime.UtcNow;

            var rsa = new RsaEncryption(File.ReadAllBytes(_publicKeyFilename));
            
            rsa.generateAes256SymmetricKey();
            var encryptedSymmetricKey = rsa.encryptAes256SymmetricKeyWithPublicKey();

            var msg = UTF8Encoding.UTF8.GetBytes("Hello from CSharp, " + now.ToString("yyyy-MM-ddTHH:mm:ss.fffffffZ") + ".");
            var encryptedData = rsa.encryptWithAes256AndSymmetricKey(msg);

            var filename = Path.Combine(_outputPath, 
                "from_CSharp_" + now.ToString("yyyy-MM-dd") + "_" + now.ToString("HHmmss") + "_" + now.ToString("fffffff") + ".encrypted");
            string filedata =
                "encryptedSymmetricKey" + "\t" + Convert.ToBase64String(encryptedSymmetricKey) + "\r\n" +
                "encryptedIv" + "\t" + Convert.ToBase64String(encryptedData.iv) + "\r\n" +
                "encryptedMsg" + "\t" + Convert.ToBase64String(encryptedData.encrypted) + "\r\n";
            File.WriteAllBytes(filename, UTF8Encoding.UTF8.GetBytes(filedata));
        }

        public static void FromPrivateSide()
        {
            var rsa = new RsaEncryption(File.ReadAllBytes(_publicKeyFilename), File.ReadAllBytes(_privateKeyFilename));

            foreach(var file in Directory.GetFiles(_outputPath))
            {
                if (file.EndsWith(".encrypted"))
                {
                    byte[] encryptedSymmetricKey = null;
                    byte[] encryptedIv = null;
                    byte[] encryptedMsg = null;

                    foreach(var line in File.ReadLines(file, UTF8Encoding.UTF8))
                    {
                        var lineParts = line.Split('\t');

                        if (lineParts.Length == 2)
                        {
                            try
                            {
                                string name = lineParts[0];
                                byte[] value = Convert.FromBase64String(lineParts[1].Trim());

                                if (name == "encryptedSymmetricKey") encryptedSymmetricKey = value;
                                else if (name == "encryptedIv") encryptedIv = value;
                                else if (name == "encryptedMsg") encryptedMsg = value;
                            }
                            catch { }
                        }
                    }

                    if (encryptedSymmetricKey != null && encryptedIv != null && encryptedMsg != null)
                    {
                        Console.WriteLine(file);
                        try
                        {
                            rsa.decryptAes256SymmetricKeyWithPrivateKey(encryptedSymmetricKey);

                            string msg = UTF8Encoding.UTF8.GetString(rsa.decryptWithAes256AndSymmetricKey(encryptedIv, encryptedMsg));
                            Console.WriteLine(msg);
                        }
                        catch (Exception ex)
                        {
                            Console.WriteLine("!!! error: " + ex.Message);
                        }

                        Console.WriteLine();
                    }
                }
            }
        }

        static void Main(string[] args)
        {
            RetrieveProgramPath();

            // bin\CSharp\Debug\RsaInteroperability.exe
            string RootPath = Path.Combine(_programPath, "..", "..", "..");

            if (!CheckRootPath(RootPath))
                throw new Exception("Root path not found: " + RootPath + ".");

            FromWebsite();
            FromPrivateSide();

            Console.WriteLine("Press ENTER to exit.");
            Console.ReadLine();
        }
    }
}
