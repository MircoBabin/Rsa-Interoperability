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

class Aes256Encryption
{
    private $aes256SymmetricKey;

    public function __construct($aes256SymmetricKey = null)
    {
        if (null !== $aes256SymmetricKey) {
            $this->setAes256SymmetricKey($aes256SymmetricKey);
        } else {
            $this->clearAes256SymmetricKey();
        }
    }

    public function generateAes256SymmetricKey()
    {
        $this->setAes256SymmetricKey(random_bytes(32));
    }

    public function clearAes256SymmetricKey()
    {
        $this->aes256SymmetricKey = null;
    }

    public function issetAes256SymmetricKey()
    {
        try {
            $this->getAes256SymmetricKey();

            return true;
        } catch (\Exception $ex) {
            return false;
        }
    }

    public function getAes256SymmetricKey()
    {
        if (!is_string($this->aes256SymmetricKey)) {
            throw new \Exception('aes256SymmetricKey is not a string.');
        }

        if (32 !== strlen($this->aes256SymmetricKey)) {
            throw new \Exception('aes256SymmetricKey must have length of 32 bytes, but is '.strlen($this->aes256SymmetricKey).' bytes.');
        }

        return $this->aes256SymmetricKey;
    }

    public function setAes256SymmetricKey($aes256SymmetricKey)
    {
        if (!is_string($aes256SymmetricKey)) {
            throw new \Exception('$aes256SymmetricKey must be a string.');
        }

        if (32 !== strlen($aes256SymmetricKey)) {
            throw new \Exception('$aes256SymmetricKey must have length of 32 bytes, but is '.strlen($aes256SymmetricKey).' bytes.');
        }

        $this->aes256SymmetricKey = $aes256SymmetricKey;
    }

    public function encrypt_Cbc_Pkcs7Padding($data, $options = [])
    {
        $method = 'aes-256-cbc';

        $ivLength = openssl_cipher_iv_length($method);
        if (false === $ivLength) {
            throw new \Exception('openssl_cipher_iv_length('.$method.') failed: '.openssl_error_string());
        }

        if (isset($options['iv'])) {
            $iv = $options['iv'];
            if (!is_string($iv)) {
                throw new \Exception('$options[\'iv\'] is not a string.');
            }
            if (strlen($iv) !== $ivLength) {
                throw new \Exception('$options[\'iv\'] must have length '.$ivLength.', but '.strlen($iv).' bytes were provided.');
            }
        } else {
            $iv = random_bytes($ivLength);
            if (strlen($iv) !== $ivLength) {
                throw new \Exception('random_bytes('.$ivLength.') failed, '.strlen($iv).' bytes were returned.');
            }
        }

        $symmetricKey = $this->getAes256SymmetricKey();

        if (isset($options['sha256Prefixed']) && true === $options['sha256Prefixed']) {
            $dataSha256 = hash('sha256', $data, true);
            if (32 !== strlen($dataSha256)) {
                throw new \Exception('sha256 must produce 32 bytes hash, but produced ' + strlen($dataSha256) + ' bytes.');
            }

            $encrypted = openssl_encrypt($dataSha256.$data, $method, $symmetricKey, OPENSSL_RAW_DATA, $iv); // uses Pkcs#7 padding
        } else {
            $encrypted = openssl_encrypt($data, $method, $symmetricKey, OPENSSL_RAW_DATA, $iv); // uses Pkcs#7 padding
        }
        if (false === $encrypted) {
            throw new \Exception('openssl_encrypt failed: '.openssl_error_string());
        }

        return [
            'iv' => $iv, // iv (Initialization Vector) is a binary string. Use base64_encode for communication.
            'encrypted' => $encrypted, // encrypted is a binary string. Use base64_encode for communication.
        ];
    }

    public function decrypt_Cbc_Pkcs7Padding($iv, $encrypted, $options = [])
    {
        $method = 'aes-256-cbc';

        $ivLength = openssl_cipher_iv_length($method);
        if (false === $ivLength) {
            throw new \Exception('openssl_cipher_iv_length('.$method.') failed: '.openssl_error_string());
        }
        if (!is_string($iv)) {
            throw new \Exception('$iv is not a string.');
        }
        if (strlen($iv) !== $ivLength) {
            throw new \Exception('$iv must have length '.$ivLength.', but '.strlen($iv).' bytes were provided.');
        }

        $symmetricKey = $this->getAes256SymmetricKey();

        $data = openssl_decrypt($encrypted, $method, $symmetricKey, OPENSSL_RAW_DATA, $iv); // uses Pkcs#7 padding
        if (false === $data) {
            throw new \Exception('openssl_decrypt failed: '.openssl_error_string());
        }

        if (isset($options['sha256Prefixed']) && true === $options['sha256Prefixed']) {
            if (strlen($data) < 32) {
                throw new \Exception('sha256 prefixed data must be at least 32 bytes, but is ' + strlen($data) + ' bytes.');
            }

            $dataSha256 = substr($data, 0, 32);
            $data = substr($data, 32);

            $compareSha256 = hash('sha256', $data, true);
            if (32 !== strlen($compareSha256)) {
                throw new \Exception('sha256 must produce 32 bytes hash, but produced ' + strlen($compareSha256) + ' bytes.');
            }

            if ($compareSha256 !== $dataSha256) {
                throw new \Exception('Decrypted prefixed sha256 does not match.');
            }
        }

        return $data;
    }
}
