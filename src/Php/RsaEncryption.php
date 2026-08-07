<?php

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
Version: 7 august 2026

Minimal Php 7 version is required.
*/

namespace RsaInteroperability;

class RsaEncryption
{
    private $publicKey;
    private $privateKey;
    private $aes256Encryption;

    private static function createOpensslConfFile()
    {
        // generate a default openssl.conf file

        $opensslConfContents = <<<EOS
        [ req ]
        default_bits       = 2048
        distinguished_name = req_distinguished_name
        attributes         = req_attributes

        # Stop confirmation prompts. All information is contained below.
        prompt             = no

        # The extensions to add to a certificate request - see [ v3_req ]
        req_extensions     = v3_req

        [ req_distinguished_name ]
        # Describe the Subject (ie the origanisation).
        # The first 6 below could be shortened to: C ST L O OU CN
        # The short names are what are shown when the certificate is displayed.
        # Eg the details below would be shown as:
        #    Subject: C=UK, ST=Hertfordshire, L=My Town, O=Some Organisation, OU=Some Department, CN=www.example.com/emailAddress=bofh@example.com

        # Leave as long names as it helps documentation

        countryName            = NL
        stateOrProvinceName    = RsaEncryption
        localityName           = RsaEncryption
        organizationName       = RsaEncryption
        organizationalUnitName = RsaEncryption
        commonName             = RsaEncryption
        emailAddress           = RsaEncryption

        [ req_attributes ]
        challengePassword     = A challenge password
        challengePassword_min = 0
        challengePassword_max = 120
        
        unstructuredName      = RsaEncryption

        [ v3_req ]

        # X509v3 extensions to add to a certificate request
        # See x509v3_config
        
        # What the key can/cannot be used for:
        basicConstraints = CA:FALSE
        keyUsage = nonRepudiation, digitalSignature, keyEncipherment, dataEncipherment
        extendedKeyUsage = clientAuth,serverAuth
        
        # The subjectAltName is where you give the names of extra web sites.
        # You may have more than one of these, so put in the section [ alt_names ]
        # If you do not have any extra names, comment the next line out.
        #subjectAltName = @alt_names
        
        [ alt_names ]
        # List of all the other DNS names that the certificate should work for.

        #DNS.1 = devel.example.com
        #DNS.2 = ipv6.example.com
        #DNS.3 = ipv4.example.com
        #DNS.4 = test.example.com
        #DNS.5 = party.example.com        
        EOS;

        $opensslConfFilename = @tempnam(sys_get_temp_dir(), 'openssl.conf');
        if (false === $opensslConfFilename) {
            throw new \Exception('Error generating a temporary filename for openssl.conf');
        }
        if (false === @file_put_contents($opensslConfFilename, $opensslConfContents)) {
            throw new \Exception('Error writing to temporary openssl.conf: '.$opensslConfFilename);
        }

        return $opensslConfFilename;
    }

    public static function generateKeyPair($options = [])
    {
        $opensslConfFilename = (isset($options['openssl.conf']) && is_string($options['openssl.conf']) ? $options['openssl.conf'] : null);
        $privateKeyPassword = (isset($options['privateKeyPassword']) && is_string($options['privateKeyPassword']) ? $options['privateKeyPassword'] : null);
        $digestAlgorithm = (isset($options['digestAlgorithm']) && is_int($options['digestAlgorithm']) ? $options['digestAlgorithm'] : OPENSSL_ALGO_SHA512);
        $privateKeyBits = (isset($options['privateKeyBits']) && is_int($options['privateKeyBits']) ? $options['privateKeyBits'] : 4096);
        $privateKeyType = (isset($options['privateKeyType']) && is_int($options['privateKeyType']) ? $options['privateKeyType'] : OPENSSL_KEYTYPE_RSA);

        $opensslConfCreated = false;
        if (null === $opensslConfFilename) {
            $opensslConfFilename = static::createOpensslConfFile();
            $opensslConfCreated = true;
        }
        try {
            $result = openssl_pkey_new([
                'config' => $opensslConfFilename,
                'digest_alg' => $digestAlgorithm,
                'private_key_bits' => $privateKeyBits,
                'private_key_type' => $privateKeyType,
            ]);
            if (false === $result) {
                throw new \Exception('openssl_pkey_new failed: '.openssl_error_string());
            }
            $keypair = $result;

            $pemPrivateKey = '';
            $result = openssl_pkey_export(
                $keypair,
                $pemPrivateKey,
                $privateKeyPassword,
                [
                    'config' => $opensslConfFilename,
                ]);
            if (false === $result) {
                throw new \Exception('openssl_pkey_export failed: '.openssl_error_string());
            }
            if (!is_string($pemPrivateKey) || 0 === strlen($pemPrivateKey)) {
                throw new \Exception('openssl_pkey_export failed for private key: '.var_export($pemPrivateKey, true));
            }

            $result = openssl_pkey_get_details($keypair);
            if (false === $result) {
                throw new \Exception('openssl_pkey_get_details failed: '.openssl_error_string());
            }
            if (!isset($result['key'])) {
                throw new \Exception('openssl_pkey_get_details failed, no [\'key\'] index: '.var_export($result, true));
            }
            $pemPublicKey = $result['key'];

            return [
                'pemPrivateKey' => $pemPrivateKey, // pem format
                'pemPublicKey' => $pemPublicKey, // pem format
                'this' => new static($pemPublicKey, $pemPrivateKey, $privateKeyPassword), // also tests if sign/verify works
            ];
        } finally {
            if ($opensslConfCreated) {
                @unlink($opensslConfFilename);
            }
        }
    }

    public function __construct($pemPublicKey, $pemPrivateKey = null, $privateKeyPassword = null)
    {
        $this->aes256Encryption = new Aes256Encryption();

        $this->loadPublicKey($pemPublicKey);
        $this->loadPrivateKey($pemPrivateKey, $privateKeyPassword);
    }

    public function getPublicKeyAsDER()
    {
        /*
        The public key PEM format looks like:
        -----BEGIN PUBLIC KEY-----
        ...base64 encoded...
        ...base64 encoded...
        ... === ...
        -----END PUBLIC KEY-----

        This must be converted to DER encoding for Browser javascript function window.crypto.subtle.importKey('spki') SubjectPublicKeyInfo.
        Decode the ...base64 encoded... part. This is the correct DER encoding.
        */

        $keyData = openssl_pkey_get_details($this->publicKey);
        if (false === $keyData) {
            throw new \Exception('openssl_pkey_get_details failed: '.openssl_error_string());
        }
        if (!isset($keyData['key'])) {
            throw new \Exception('openssl_pkey_get_details failed, no [\'key\'] index: '.var_export($keyData, true));
        }
        $pemPublicKey = $keyData['key'];

        $beginMarker = '-----BEGIN PUBLIC KEY-----';
        $endMarker = '-----END PUBLIC KEY-----';

        $p1 = strpos($pemPublicKey, $beginMarker);
        if (false === $p1) {
            throw new \Exception($beginMarker.' begin marker not found.');
        }
        $p1 += strlen($beginMarker);

        $p2 = strpos($pemPublicKey, $endMarker, $p1);
        if (false === $p2) {
            throw new \Exception($endMarker.' end marker not found.');
        }

        $base64 = substr($pemPublicKey, $p1, $p2 - $p1);
        $base64 = preg_replace('/\s+/', '', $base64); // strip all whitespace

        $der = base64_decode($base64);
        if (false === $der) {
            throw new \Exception('Base64 decode failed.');
        }

        return $der;
    }

    private function loadPublicKey($pemPublicKey)
    {
        $this->publicKey = null;

        if (null === $pemPublicKey) {
            return;
        }

        $result = openssl_pkey_get_public($pemPublicKey);
        if (false === $result) {
            throw new \Exception('openssl_pkey_get_public failed: '.openssl_error_string());
        }

        $this->publicKey = $result;
    }

    private function loadPrivateKey($pemPrivateKey, $privateKeyPassword)
    {
        $this->privateKey = null;

        if (null === $pemPrivateKey) {
            return;
        }

        if (null === $this->publicKey) {
            throw new \Exception('The public key must also be provided, when providing the private key.');
        }

        $result = openssl_pkey_get_private($pemPrivateKey, $privateKeyPassword);
        if (false === $result) {
            throw new \Exception('openssl_pkey_get_private failed: '.openssl_error_string());
        }

        $this->privateKey = $result;
    }

    public function testPrivateKey()
    {
        if (null === $this->privateKey) {
            throw new Exception('Private key is missing.');
        }

        $this->createSignatureWithPrivateKey('Test if private key and public key are a valid keypair: '.time());

        if ($this->issetAes256SymmetricKey()) {
            $savedKey = $this->getAes256SymmetricKey();
        } else {
            $savedKey = null;
        }
        try {
            $this->setAes256SymmetricKey('12345678901234567890123456789012');
            if ('12345678901234567890123456789012' !== $this->getAes256SymmetricKey()) {
                throw new \Exception('setAes256SymmetricKey() check failed.');
            }

            $this->generateAes256SymmetricKey();
            $key = $this->getAes256SymmetricKey();
            if ('12345678901234567890123456789012' === $key) {
                throw new \Exception('generateAes256SymmetricKey() did not generate anything.');
            }

            $keyEncrypted = $this->encryptAes256SymmetricKeyWithPublicKey();
            if ($keyEncrypted === $key) {
                throw new \Exception('encryptAes256SymmetricKeyWithPublicKey() did not encrypt anything.');
            }

            $this->clearAes256SymmetricKey();
            $this->decryptAes256SymmetricKeyWithPrivateKey($keyEncrypted);
            $keyDecrypted = $this->getAes256SymmetricKey();
            if ($keyDecrypted !== $key) {
                throw new \Exception('encryptAes256SymmetricKeyWithPublicKey() / decryptAes256SymmetricKeyWithPublicKey() check failed.');
            }

            $data = 'Let the public website generate a random key with generateAes256SymmetricKey(). '.
                    'Transfer generated key with encryptAes256SymmetricKeyWithPublicKey() to the private side. '.
                    'Use decryptAes256SymmetricKeyWithPrivateKey() on the private side. '.
                    'Both sides now have the same generated symmetric key. '.
                    ''.
                    'Test sending some data using aes-256 symmetric encryption. '.
                    'Transport both iv (Initialization Vector) and encrypted to the other side.';
            $dataEncrypted = $this->encryptWithAes256AndSymmetricKey($data);
            if ($dataEncrypted === $data) {
                throw new \Exception('encryptWithAes256AndSymmetricKey() did not encrypt anything.');
            }

            $dataDecrypted = $this->decryptWithAes256AndSymmetricKey($dataEncrypted['iv'], $dataEncrypted['encrypted']);
            if ($dataDecrypted !== $data) {
                throw new \Exception('encryptWithAes256AndSymmetricKey() / decryptWithAes256AndSymmetricKey() check failed.');
            }
        } finally {
            if (null !== $savedKey) {
                $this->setAes256SymmetricKey($savedKey);
            } else {
                $this->clearAes256SymmetricKey();
            }
        }
    }

    public function createSignatureWithPrivateKey($data, $options = [])
    {
        $algorithm = (isset($options['algorithm']) ? $options['algorithm'] : OPENSSL_ALGO_SHA256);

        if (null === $this->privateKey) {
            throw new \Exception('private key is missing');
        }

        $signature = '';
        $result = openssl_sign($data, $signature, $this->privateKey, $algorithm);
        if (false === $result) {
            throw new \Exception('openssl_sign failed: '.openssl_error_string());
        }

        if (!$this->verifySignatureWithPublicKey($data, $signature)) {
            throw new \Exception('verify failed');
        }

        return $signature; // signature is a binary string. Use base64_encode() for communication.
    }

    public function verifySignatureWithPublicKey($data, $signature, $options = [])
    {
        $algorithm = (isset($options['algorithm']) ? $options['algorithm'] : OPENSSL_ALGO_SHA256);

        if (null === $this->publicKey) {
            throw new \Exception('public key is missing');
        }

        $result = openssl_verify($data, $signature, $this->publicKey, $algorithm);
        if (false === $result || -1 === $result) {
            throw new \Exception('openssl_verify failed: '.openssl_error_string());
        }

        if (0 === $result) {
            return false;
        } elseif (1 === $result) {
            return true;
        } else {
            throw new \Exception('openssl_verify unknown $result: '.var_export($result, true));
        }
    }

    public function encryptWithPublicKey($data, $options = [])
    {
        $padding = (isset($options['padding']) ? $options['padding'] : OPENSSL_PKCS1_OAEP_PADDING);

        if (null === $this->publicKey) {
            throw new \Exception('public key is missing');
        }

        switch ($padding) {
            case OPENSSL_PKCS1_PADDING:
                $paddingLength = 11; // Must not be used, is insecure!
                break;

            case OPENSSL_PKCS1_OAEP_PADDING:
                $paddingLength = 42; // (2 * (hashLengthBits / 8)) + 2             PKCS1 hash is sha1 (160 bits, 20 bytes)
                break;

            case OPENSSL_NO_PADDING:
                $paddingLength = 0;
                break;

            default:
                throw new \Exception('unknown padding: '.$padding);
        }

        $result = openssl_pkey_get_details($this->publicKey);
        if (false === $result) {
            throw new \Exception('openssl_pkey_get_details for public-key failed: '.openssl_error_string());
        }
        if (!isset($result['bits'])) {
            throw new \Exception('openssl_pkey_get_details for public-key did not return "bits": '.var_export($result, true));
        }
        $keyLength = intdiv(intval($result['bits']), 8);

        $maxDataLength = $keyLength - $paddingLength;
        if (strlen($data) > $maxDataLength) {
            throw new \Exception('$data length '.strlen($data).' exceeds maximum encryption length of '.$maxDataLength.' bytes ('.$keyLength.' key-length minus '.$paddingLength.'padding-length)');
        }

        $encrypted = '';
        $result = openssl_public_encrypt($data, $encrypted, $this->publicKey, $padding);
        if (false === $result) {
            throw new \Exception('openssl_public_encrypt failed: '.openssl_error_string());
        }

        return $encrypted; // encrypted is a binary string. Use base64_encode for communication.
    }

    public function decryptWithPrivateKey($encrypted, $options = [])
    {
        $padding = (isset($options['padding']) ? $options['padding'] : OPENSSL_PKCS1_OAEP_PADDING);

        if (null === $this->privateKey) {
            throw new \Exception('private key is missing');
        }

        $data = '';
        $result = openssl_private_decrypt($encrypted, $data, $this->privateKey, $padding);
        if (false === $result) {
            throw new \Exception('openssl_private_decrypt failed: '.openssl_error_string());
        }

        return $data;
    }

    public function generateAes256SymmetricKey()
    {
        $this->aes256Encryption->generateAes256SymmetricKey();
    }

    public function clearAes256SymmetricKey()
    {
        $this->aes256Encryption->clearAes256SymmetricKey();
    }

    public function issetAes256SymmetricKey()
    {
        return $this->aes256Encryption->issetAes256SymmetricKey();
    }

    public function getAes256SymmetricKey()
    {
        return $this->aes256Encryption->getAes256SymmetricKey();
    }

    public function setAes256SymmetricKey($symmetricKey)
    {
        return $this->aes256Encryption->setAes256SymmetricKey($symmetricKey);
    }

    public function encryptAes256SymmetricKeyWithPublicKey()
    {
        $key = $this->getAes256SymmetricKey();
        if (null === $key) {
            throw new \Exception('generateAes256SymmetricKey() first.');
        }

        return $this->encryptWithPublicKey(
            random_bytes(32).
            $key. // 32 bytes
            sha1($key, true). // 20 bytes
            md5($key, true). // 16 bytes
            random_bytes(28)
        ); // encrypted is a binary string. Use base64_encode for communication.
    }

    public function decryptAes256SymmetricKeyWithPrivateKey($encryptedAes256SymmetricKey)
    {
        $decrypted = $this->decryptWithPrivateKey($encryptedAes256SymmetricKey);
        if (strlen($decrypted) < 128) {
            throw new \Exception('decrypted size is less than 128.');
        }

        $key = substr($decrypted, 32, 32);
        $key_sha1 = substr($decrypted, 64, 20);
        $key_md5 = substr($decrypted, 84, 16);

        if (sha1($key, true) !== $key_sha1) {
            throw new \Exception('decrypted sha1 does not match.');
        }

        if (md5($key, true) !== $key_md5) {
            throw new \Exception('decrypted md5 does not match.');
        }

        $this->setAes256SymmetricKey($key);
    }

    public function encryptWithAes256AndSymmetricKey($data, $options = [])
    {
        return $this->aes256Encryption->encrypt_Cbc_Pkcs7Padding($data, $options);

        /*
        return [
            'iv' => $iv, // iv (Initialization Vector) is a binary string. Use base64_encode for communication.
            'encrypted' => $encrypted, // encrypted is a binary string. Use base64_encode for communication.
        ];
        */
    }

    public function decryptWithAes256AndSymmetricKey($iv, $encrypted, $options = [])
    {
        return $this->aes256Encryption->decrypt_Cbc_Pkcs7Padding($iv, $encrypted, $options);
    }
}
