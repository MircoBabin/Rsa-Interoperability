[![Github All Releases](https://img.shields.io/github/downloads/MircoBabin/Rsa-Interoperability/total)](https://github.com/MircoBabin/Rsa-Interoperability/releases)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](https://github.com/MircoBabin/Rsa-Interoperability/blob/master/LICENSE.md)

# Rsa / Aes256 Interoperability
Rsa / Aes256 interoperability is a library to transfer data encrypted between platforms, using the PEM keypair format. Currently the C# and Php platform are supported.

Delphi is also supported using the commercial product Secure Blackbox from /n Software.

# Usage

Rsa cannot encrypt large chunks of information. Aes256 is required for this. Use the following algorithm: 

* Generate an Aes256 key and send it via Rsa public/private key encryption. The Aes256 key is small enough to be encrypted with Rsa.
* Then use Aes256 communication with the exchanged key.

## Usage - keypair

See src/Php/Program_CreateKeyPair.php how to create a keypair. C# has no function to generate a key pair.

* Generate a public/private key pair in PEM format. These are 2 ASCII files containing base64 between two markers.

```
-----BEGIN PUBLIC KEY-----
...base64...
-----END PUBLIC KEY-----
```

```
-----BEGIN PRIVATE KEY-----
...base64...
-----END PRIVATE KEY-----
```

* The public key can be distributed, e.g., as part of a public website or as part of an executable.
* The private key is kept private somewhere. E.g. in KeePass password manager.

## Usage - setup

* Generate on the public side an random Aes256 key using the function ```generateAes256SymmetricKey()```.
* Use RSA to encrypt the generated random Aes256 key for the private side. Use the function ```encryptAes256SymmetricKeyWithPublicKey()```.
* Now transfer the encrypted Aes256 key to the private side. E.g. via http, network, file, named-pipe, usb-stick, etc.
* On the private side import the encrypted Aes256 key using the function ```decryptAes256SymmetricKeyWithPrivateKey()```.
* Now both sides have the same Aes256 symmetric key.

## Usage - encrypted communication

Both sides still have the same Aes256 symmetric key.

* One side, it doesn't matter if it is the public or the private side, encrypts data using the function ```encryptWithAes256AndSymmetricKey()```.
* Now transfer the iv (initialization vector) and encrypted data to the other side. E.g. via http, network, file, named-pipe, usb-stick, etc.
* The other side decrypts the data using the function ```decryptWithAes256AndSymmetricKey()```.

# C#

See the src/CSharp/RsaInteroperability folder.

Import the RsaEncryption.cs file into your project. And maybe adjust the namespace.

# Php

See the src/Php folder.

Php needs 2 files: RsaEncryption.php and Aes256Encryption.php. And needs the Openssl extension.

```
require_once __DIR__.'/Aes256Encryption.php';
require_once __DIR__.'/RsaEncryption.php';

use RsaInteroperability\RsaEncryption;
```

# Delphi via Secure Blackbox

Secure Blackbox is a commercial product made by /n Software. See https://www.nsoftware.com/sbb

See the src/Delphi-SecureBlackBox-nSoftware folder.

# Contributions
Contributions are welcome. Please read [CONTRIBUTING.md](CONTRIBUTING.md "contributing") before making any contribution!

# License
[The license is MIT.](LICENSE.md "license")





