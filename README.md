# hash-cracker

identifies hash types and optionally cracks them using hashcat or john the ripper. throw a hash at it and it'll tell you what it probably is, plus the right hashcat mode and john format to use.

saves you from googling "what hash is 32 characters hex" for the thousandth time.

## what it does

- auto-detects hash type from format/length (MD5, SHA-1, SHA-256, SHA-512, bcrypt, NTLM, MySQL, phpass, etc.)
- shows hashcat mode number and john format for each match
- optionally cracks using hashcat or john with a wordlist
- handles hash files (one hash per line) for batch identification
- auto-finds rockyou.txt if it's in the usual places

## install

```
pip3 install colorama
```

for cracking you need hashcat and/or john:

```
sudo apt install hashcat john
```

rockyou should already be on parrot at `/usr/share/wordlists/rockyou.txt`. if it's gzipped:

```
sudo gunzip /usr/share/wordlists/rockyou.txt.gz
```

## usage

identify a hash:

```
python3 hash_crack.py 5f4dcc3b5aa765d61d8327deb882cf99
```

identify and crack with hashcat:

```
python3 hash_crack.py 5f4dcc3b5aa765d61d8327deb882cf99 --hashcat
```

crack with john:

```
python3 hash_crack.py '$2y$10$abcdef...' --john
```

use a custom wordlist:

```
python3 hash_crack.py 5f4dcc3b5aa765d61d8327deb882cf99 --hashcat -w /path/to/wordlist.txt
```

identify hashes from a file:

```
python3 hash_crack.py -f hashes.txt
```

just identify, don't try to crack:

```
python3 hash_crack.py '$6$rounds=5000$salt$...' --identify-only
```

## example output

```
hash: 5f4dcc3b5aa765d61d8327deb882cf99
length: 32 characters

possible types:
  * MD5                       hashcat: hashcat -m 0      john: john --format=raw-md5

attempting to crack as MD5...
using wordlist: /usr/share/wordlists/rockyou.txt

cracked: 5f4dcc3b5aa765d61d8327deb882cf99 -> password
```

## supported hash types

MD5, SHA-1, SHA-224, SHA-256, SHA-384, SHA-512, MD5crypt, bcrypt, SHA-256crypt, SHA-512crypt, Apache MD5, yescrypt, NTLM, MySQL 3.x, MySQL 4.1+, LDAP SHA1/SSHA/MD5, PHPass (WordPress/phpBB), PBKDF2, Django hashes, and more.

## all options

```
hash                  the hash to identify (positional)
-f, --file            file with hashes (one per line)
-w, --wordlist        wordlist for cracking (default: auto-find rockyou)
--hashcat             crack using hashcat
--john                crack using john the ripper
--identify-only       just identify, don't crack
```
