<?php

require_once __DIR__.'/Aes256Encryption.php';
require_once __DIR__.'/RsaEncryption.php';

// use Exception;
use RsaInteroperability\RsaEncryption;

class Program
{
    private $programPath = null;
    private $publicKeyFilename = null;
    private $privateKeyFilename = null;
    private $outputPath = null;

    private function RetrieveProgramPath()
    {
        $this->programPath = __DIR__;
    }

    private function CheckRootPath($path)
    {
        $publicKey = $path.'/assets/RsaTestKey/key-public.pem';
        $privateKey = $path.'/assets/RsaTestKey/key-private.pem';
        $output = $path.'/Test';

        if (!file_exists($publicKey) || !file_exists($privateKey) || !is_dir($output)) {
            return false;
        }

        $this->publicKeyFilename = $publicKey;
        $this->privateKeyFilename = $privateKey;
        $this->outputPath = $output;

        return true;
    }

    private function FromWebsite()
    {
        $now = time();

        $rsa = new RsaEncryption(file_get_contents($this->publicKeyFilename));

        $rsa->generateAes256SymmetricKey();
        $encryptedSymmetricKey = $rsa->encryptAes256SymmetricKeyWithPublicKey();

        $msg = 'Hello from Php, '.date('y-m-d\\TH:i:s', $now).'.0000000Z'.'.';
        $encryptedData = $rsa->encryptWithAes256AndSymmetricKey($msg);

        $filename = $this->outputPath.
            '/from_Php_'.date('y-m-d', $now).'_'.date('His', $now).'_0000000'.'.encrypted';
        $filedata =
            'encryptedSymmetricKey'."\t".base64_encode($encryptedSymmetricKey)."\r\n".
            'encryptedIv'."\t".base64_encode($encryptedData['iv'])."\r\n".
            'encryptedMsg'."\t".base64_encode($encryptedData['encrypted'])."\r\n";
        file_put_contents($filename, $filedata);
    }

    private function FromPrivateSide()
    {
        $rsa = new RsaEncryption(file_get_contents($this->publicKeyFilename), file_get_contents($this->privateKeyFilename));

        $dirHandle = opendir($this->outputPath);
        if (false === $dirHandle) {
            throw new Exception('Error opening output directory.');
        }

        while (true) {
            $file = readdir($dirHandle);
            if (false === $file) {
                break;
            }
            $file = $this->outputPath.'/'.$file;

            if (str_ends_with($file, '.encrypted')) {
                $encryptedSymmetricKey = null;
                $encryptedIv = null;
                $encryptedMsg = null;

                foreach (file($file) as $line) {
                    $lineParts = explode("\t", $line);

                    if (2 === count($lineParts)) {
                        try {
                            $name = $lineParts[0];
                            $value = base64_decode($lineParts[1]);

                            if ('encryptedSymmetricKey' === $name) {
                                $encryptedSymmetricKey = $value;
                            } elseif ('encryptedIv' === $name) {
                                $encryptedIv = $value;
                            } elseif ('encryptedMsg' === $name) {
                                $encryptedMsg = $value;
                            }
                        } catch (Excepion $ex) {
                        }
                    }
                }

                if (null !== $encryptedSymmetricKey && null !== $encryptedIv && null !== $encryptedMsg) {
                    echo $file.PHP_EOL;
                    try {
                        $rsa->decryptAes256SymmetricKeyWithPrivateKey($encryptedSymmetricKey);

                        $msg = $rsa->decryptWithAes256AndSymmetricKey($encryptedIv, $encryptedMsg);
                        echo $msg.PHP_EOL;
                    } catch (Exception $ex) {
                        echo '!!! error: '.$ex->getMessage().PHP_EOL;
                    }

                    echo PHP_EOL;
                }
            }
        }

        closedir($dirHandle);
    }

    public function __construct($args)
    {
        $this->RetrieveProgramPath();

        // src\Php\Program.php
        $RootPath = $this->programPath.'/../..';

        if (!$this->CheckRootPath($RootPath)) {
            throw new \Exception('Root path not found: '.$RootPath.'.');
        }

        $this->FromWebsite();
        $this->FromPrivateSide();

        echo 'Press ENTER to exit.'.PHP_EOL;
        readline();
    }
}

$arguments = $argv;
array_shift($arguments); // remove [0] the name that was used to run the script
new Program($arguments);
exit(0);
