<?php

require_once __DIR__.'/Aes256Encryption.php';
require_once __DIR__.'/RsaEncryption.php';

// use Exception;
use RsaInteroperability\RsaEncryption;

// -------------
// --- Setup ---
// -------------

// src\Php\Program_CreateKeyPair.php
$RootPath = __DIR__.'/../..';

$outputPath = $RootPath.'/Test';
if (!is_dir($outputPath)) {
    throw new \Exception('Root path not found: '.$RootPath.'.');
}

$publicKeyFilename = $outputPath.'/key-public.pem';
$privateKeyFilename = $outputPath.'/key-private.pem';

// ----------------
// --- Generate ---
// ----------------

echo 'Generating a keypair, this can take some time...'.PHP_EOL;

$keypair = RsaEncryption::generateKeyPair();
file_put_contents($publicKeyFilename, $keypair['pemPublicKey']);
file_put_contents($privateKeyFilename, $keypair['pemPrivateKey']);

echo PHP_EOL;
echo 'Keypair is generated:'.PHP_EOL;
echo $publicKeyFilename.PHP_EOL;
echo $privateKeyFilename.PHP_EOL;

echo PHP_EOL;
echo 'Press ENTER to exit.'.PHP_EOL;
readline();

exit(0);
