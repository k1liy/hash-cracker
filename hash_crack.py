#!/usr/bin/env python3

import argparse
import sys
import os
import re
import subprocess
import shutil

try:
    from colorama import Fore, Style, init
    init()
except ImportError:
    class Fore:
        RED = GREEN = YELLOW = CYAN = WHITE = MAGENTA = RESET = ''
    class Style:
        BRIGHT = RESET_ALL = ''

# hash patterns: regex -> (name, hashcat mode, john format)
HASH_PATTERNS = [
    (r'^[a-fA-F0-9]{32}$', 'MD5', '0', 'raw-md5'),
    (r'^[a-fA-F0-9]{40}$', 'SHA-1', '100', 'raw-sha1'),
    (r'^[a-fA-F0-9]{64}$', 'SHA-256', '1400', 'raw-sha256'),
    (r'^[a-fA-F0-9]{128}$', 'SHA-512', '1700', 'raw-sha512'),
    (r'^[a-fA-F0-9]{32}:[a-fA-F0-9]+$', 'MD5 (salted)', '10', 'dynamic_4'),
    (r'^\$1\$', 'MD5crypt', '500', 'md5crypt'),
    (r'^\$2[ayb]\$\d+\$', 'bcrypt', '3200', 'bcrypt'),
    (r'^\$5\$', 'SHA-256crypt', '7400', 'sha256crypt'),
    (r'^\$6\$', 'SHA-512crypt', '1800', 'sha512crypt'),
    (r'^\$apr1\$', 'Apache MD5', '1600', 'md5crypt-long'),
    (r'^\$y\$', 'yescrypt', None, 'yescrypt'),
    (r'^[a-fA-F0-9]{16}$', 'Half MD5 / MySQL 3.x', '5100', None),
    (r'^[a-fA-F0-9]{56}$', 'SHA-224', None, 'raw-sha224'),
    (r'^[a-fA-F0-9]{96}$', 'SHA-384', None, 'raw-sha384'),
    (r'^\{SHA\}', 'LDAP SHA1', '101', 'ldap-sha1'),
    (r'^\{SSHA\}', 'LDAP SSHA', '111', 'ldap-ssha'),
    (r'^\{MD5\}', 'LDAP MD5', None, 'ldap-md5'),
    (r'^[a-fA-F0-9]{32}:[a-fA-F0-9]{32}$', 'NTLM:LM', None, 'netlm'),
    (r'^[a-fA-F0-9]{48}$', 'Haval-192', None, None),
    (r'^\$P\$', 'PHPass (WordPress/phpBB)', '400', 'phpass'),
    (r'^\$H\$', 'PHPass (WordPress)', '400', 'phpass'),
    (r'^pbkdf2', 'PBKDF2', None, 'pbkdf2-hmac-sha256'),
    (r'^sha1\$', 'Django SHA1', None, 'django'),
    (r'^sha256\$', 'Django SHA256', None, None),
    (r'^md5\$', 'Django MD5', None, None),
    (r'^\*[A-F0-9]{40}$', 'MySQL 4.1+', '300', 'mysql-sha1'),
]

# common rockyou paths
ROCKYOU_PATHS = [
    '/usr/share/wordlists/rockyou.txt',
    '/usr/share/seclists/Passwords/Leaked-Databases/rockyou.txt',
    '/opt/wordlists/rockyou.txt',
    os.path.expanduser('~/wordlists/rockyou.txt'),
]


def identify_hash(hash_str):
    """figure out what type of hash this is"""
    hash_str = hash_str.strip()
    matches = []

    for pattern, name, hashcat_mode, john_format in HASH_PATTERNS:
        if re.match(pattern, hash_str):
            matches.append({
                'name': name,
                'hashcat_mode': hashcat_mode,
                'john_format': john_format,
            })

    return matches


def find_wordlist(custom_path=None):
    """find a wordlist to use"""
    if custom_path:
        if os.path.exists(custom_path):
            return custom_path
        print(f"{Fore.RED}wordlist not found: {custom_path}{Style.RESET_ALL}")
        return None

    for path in ROCKYOU_PATHS:
        if os.path.exists(path):
            return path

    # check for gzipped rockyou
    gz_path = '/usr/share/wordlists/rockyou.txt.gz'
    if os.path.exists(gz_path):
        print(f"{Fore.YELLOW}rockyou.txt is gzipped. decompress it first:{Style.RESET_ALL}")
        print(f"  sudo gunzip {gz_path}")
        return None

    print(f"{Fore.YELLOW}couldn't find rockyou.txt anywhere. specify a wordlist with -w{Style.RESET_ALL}")
    return None


def crack_with_hashcat(hash_str, hash_type, wordlist, extra_args=None):
    """run hashcat against the hash"""
    if not shutil.which('hashcat'):
        print(f"{Fore.RED}hashcat not installed. install it: sudo apt install hashcat{Style.RESET_ALL}")
        return None

    if not hash_type['hashcat_mode']:
        print(f"{Fore.YELLOW}no hashcat mode available for {hash_type['name']}{Style.RESET_ALL}")
        return None

    # write hash to temp file
    hash_file = '/tmp/hash_crack_input.txt'
    with open(hash_file, 'w') as f:
        f.write(hash_str + '\n')

    cmd = [
        'hashcat', '-m', hash_type['hashcat_mode'],
        '-a', '0',  # dictionary attack
        hash_file, wordlist,
        '--force',  # run even in VM
        '--potfile-disable',
        '-o', '/tmp/hash_crack_output.txt',
    ]

    if extra_args:
        cmd.extend(extra_args)

    print(f"\n{Fore.CYAN}running: {' '.join(cmd)}{Style.RESET_ALL}\n")

    try:
        result = subprocess.run(cmd, timeout=300)

        # check output
        if os.path.exists('/tmp/hash_crack_output.txt'):
            with open('/tmp/hash_crack_output.txt', 'r') as f:
                content = f.read().strip()
            if content:
                # hashcat output format: hash:password
                cracked = content.split(':')[-1] if ':' in content else content
                return cracked
    except subprocess.TimeoutExpired:
        print(f"{Fore.YELLOW}hashcat timed out after 5 minutes{Style.RESET_ALL}")
    except Exception as e:
        print(f"{Fore.RED}hashcat error: {e}{Style.RESET_ALL}")

    return None


def crack_with_john(hash_str, hash_type, wordlist, extra_args=None):
    """run john the ripper against the hash"""
    if not shutil.which('john'):
        print(f"{Fore.RED}john not installed. install it: sudo apt install john{Style.RESET_ALL}")
        return None

    if not hash_type['john_format']:
        print(f"{Fore.YELLOW}no john format available for {hash_type['name']}{Style.RESET_ALL}")
        return None

    hash_file = '/tmp/hash_crack_input.txt'
    with open(hash_file, 'w') as f:
        f.write(hash_str + '\n')

    cmd = [
        'john', f'--format={hash_type["john_format"]}',
        f'--wordlist={wordlist}',
        hash_file,
    ]

    if extra_args:
        cmd.extend(extra_args)

    print(f"\n{Fore.CYAN}running: {' '.join(cmd)}{Style.RESET_ALL}\n")

    try:
        result = subprocess.run(cmd, capture_output=True, text=True, timeout=300)
        print(result.stdout)

        # try to show cracked password
        show_result = subprocess.run(
            ['john', '--show', hash_file],
            capture_output=True, text=True
        )
        if show_result.stdout.strip():
            lines = show_result.stdout.strip().splitlines()
            for line in lines:
                if ':' in line and 'password hashes cracked' not in line.lower():
                    cracked = line.split(':')[1] if ':' in line else line
                    return cracked

    except subprocess.TimeoutExpired:
        print(f"{Fore.YELLOW}john timed out after 5 minutes{Style.RESET_ALL}")
    except Exception as e:
        print(f"{Fore.RED}john error: {e}{Style.RESET_ALL}")

    return None


def main():
    parser = argparse.ArgumentParser(
        description="identify hash types and optionally crack them"
    )
    parser.add_argument('hash', nargs='?', help='hash to identify/crack')
    parser.add_argument('-f', '--file', help='file containing hashes (one per line)')
    parser.add_argument('-w', '--wordlist', help='wordlist file for cracking')
    parser.add_argument('--hashcat', action='store_true', help='use hashcat to crack')
    parser.add_argument('--john', action='store_true', help='use john the ripper to crack')
    parser.add_argument('--identify-only', action='store_true', help='just identify, don\'t crack')

    args = parser.parse_args()

    if not args.hash and not args.file:
        parser.print_help()
        print(f"\n{Fore.CYAN}example: python3 hash_crack.py 5f4dcc3b5aa765d61d8327deb882cf99{Style.RESET_ALL}")
        sys.exit(1)

    # collect hashes
    hashes = []
    if args.hash:
        hashes.append(args.hash.strip())
    if args.file:
        if os.path.exists(args.file):
            with open(args.file, 'r') as f:
                hashes.extend(line.strip() for line in f if line.strip())
        else:
            print(f"{Fore.RED}file not found: {args.file}{Style.RESET_ALL}")
            sys.exit(1)

    for hash_str in hashes:
        print(f"\n{Style.BRIGHT}hash:{Style.RESET_ALL} {hash_str}")
        print(f"{Style.BRIGHT}length:{Style.RESET_ALL} {len(hash_str)} characters\n")

        matches = identify_hash(hash_str)

        if not matches:
            print(f"{Fore.YELLOW}couldn't identify this hash format{Style.RESET_ALL}")
            continue

        print(f"{Style.BRIGHT}possible types:{Style.RESET_ALL}")
        for i, m in enumerate(matches):
            hc = f"hashcat -m {m['hashcat_mode']}" if m['hashcat_mode'] else "n/a"
            jn = f"john --format={m['john_format']}" if m['john_format'] else "n/a"
            marker = f"{Fore.GREEN}*{Style.RESET_ALL}" if i == 0 else " "
            print(f"  {marker} {m['name']:<25} hashcat: {hc:<20} john: {jn}")

        if args.identify_only:
            continue

        if args.hashcat or args.john:
            wordlist = find_wordlist(args.wordlist)
            if not wordlist:
                continue

            best = matches[0]  # use most likely match
            print(f"\n{Fore.CYAN}attempting to crack as {best['name']}...{Style.RESET_ALL}")
            print(f"using wordlist: {wordlist}")

            cracked = None
            if args.hashcat:
                cracked = crack_with_hashcat(hash_str, best, wordlist)
            elif args.john:
                cracked = crack_with_john(hash_str, best, wordlist)

            if cracked:
                print(f"\n{Fore.GREEN}{Style.BRIGHT}cracked: {hash_str} -> {cracked}{Style.RESET_ALL}")
            else:
                print(f"\n{Fore.YELLOW}not cracked with this wordlist. try a bigger one or different rules.{Style.RESET_ALL}")

    # cleanup temp files
    for f in ['/tmp/hash_crack_input.txt', '/tmp/hash_crack_output.txt']:
        if os.path.exists(f):
            os.remove(f)


if __name__ == '__main__':
    main()
