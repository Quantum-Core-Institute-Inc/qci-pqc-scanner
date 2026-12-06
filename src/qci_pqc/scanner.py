"""Simple pattern-based cryptographic scanner for MVP.
Covers common APIs in Python, JavaScript, Java, Go, and config files.
"""

import hashlib
import re
from itertools import chain
from pathlib import Path
from typing import Iterator

from . import configured, direct_api, ipsec, node_cipher
from . import params, terraform
from . import tls
from . import minified
from .models import Finding, QuantumStatus
from .certs import DER_CERT_SUFFIXES, inspect_k8s_tls, inspect_pem
from .coverage import excluded, inspected, is_binary, reset, saw_file, skip, used
from .deps import scan_dependencies
from .infrastructure_yaml import YamlTlsInventory
from .artifacts import ARTIFACT_SUFFIXES, scan_artifacts, scan_images, is_elf
from .crossmod import collect_constants
from . import python_wrappers
from .resolve import resolve_configs, resolve_calls_and_maps

# These keys carry certificate evidence only in serialized configuration.
_TLS_CERT_FIELDS = r"""(?:tls_certificate_sds_secret_configs|tls\.crt)["']?\s*:"""

# Patterns: (regex, family, quantum_status, classical_weak, role)
PATTERNS = [
    # === Python cryptography / PyCA ===
    (r"rsa\.generate_private_key", "RSA", QuantumStatus.VULNERABLE, False, "keygen"),
    (r"ec\.generate_private_key", "ECDSA", QuantumStatus.VULNERABLE, False, "keygen"),
    (r"ed25519\.Ed25519PrivateKey", "Ed25519", QuantumStatus.VULNERABLE, False, "keygen"),
    (r"x25519\.X25519PrivateKey", "X25519", QuantumStatus.VULNERABLE, False, "keygen"),
    (r"hashes\.SHA1\b", "SHA-1", QuantumStatus.WEAK, True, "hash"),
    (r"hashes\.MD5\b", "MD5", QuantumStatus.WEAK, True, "hash"),
    (r"hashes\.SHA256\b", "SHA-256", QuantumStatus.SAFE_SYMMETRIC, False, "hash"),
    (r"hashes\.SHA512\b", "SHA-512", QuantumStatus.SAFE_SYMMETRIC, False, "hash"),
    (r"AES\.new\s*\([^)]*MODE_ECB", "AES-ECB", QuantumStatus.SAFE_SYMMETRIC, False, "encrypt"),
    (r"AES\.new\s*\([^)]*MODE_GCM", "AES-GCM", QuantumStatus.SAFE_SYMMETRIC, False, "encrypt"),
    (r"ChaCha20Poly1305", "ChaCha20-Poly1305", QuantumStatus.SAFE_SYMMETRIC, False, "encrypt"),

    # === Missed common APIs (testbench batch 1) ===
    (r"Ed25519PrivateKey\.generate\(", "Ed25519", QuantumStatus.VULNERABLE, False, "keygen"),
    (r"algorithms\.AES\b|AESGCM\b|aead\.AESGCM", "AES-GCM", QuantumStatus.SAFE_SYMMETRIC, False, "encrypt"),
    (r"algorithms\.AES\([^)]*ECB|MODE_ECB", "AES-ECB", QuantumStatus.SAFE_SYMMETRIC, False, "encrypt"),
    (r"(?<!ML-)\bDSA\b|dsa\.generate_private_key|KeyPairGenerator\.getInstance\(\s*\"DSA", "DSA", QuantumStatus.VULNERABLE, False, "keygen"),
    (r"\bDH\b|dh\.generate_parameters|KeyAgreement\.getInstance\(\s*\"DH", "DH", QuantumStatus.VULNERABLE, False, "keygen"),
    (r"HMAC\b|hmac\.new\b|Mac\.getInstance\(\s*\"Hmac", "HMAC", QuantumStatus.SAFE_SYMMETRIC, False, "mac"),
    (r"PBKDF2|pbkdf2_hmac|PBEKeySpec", "PBKDF2", QuantumStatus.SAFE_SYMMETRIC, False, "kdf"),
    (r"hashlib\.sha3_256|SHA3-256|sha3\.Sum256|EVP_sha3_256|SHA3_256\.HashData|createHash\s*\(\s*[\"']sha3-256", "SHA3-256", QuantumStatus.SAFE_SYMMETRIC, False, "hash"),
    (r"hashlib\.sha3_384|SHA3-384", "SHA3-384", QuantumStatus.SAFE_SYMMETRIC, False, "hash"),
    (r"hashlib\.sha3_512|SHA3-512|sha3\.Sum512", "SHA3-512", QuantumStatus.SAFE_SYMMETRIC, False, "hash"),
    (r"X25519MLKEM768|X25519Kyber768Draft00|x25519_mlkem768", "X25519MLKEM768", QuantumStatus.HYBRID, False, "kem"),

    # Tier 1 API names without module prefix
    (r"\bEd25519PrivateKey\b", "Ed25519", QuantumStatus.VULNERABLE, False, "keygen"),
    (r"\bX25519PrivateKey\b", "X25519", QuantumStatus.VULNERABLE, False, "keygen"),
    (r"\bAESGCM\b", "AES-GCM", QuantumStatus.SAFE_SYMMETRIC, False, "encrypt"),
    (r"\bTripleDES\b", "3DES", QuantumStatus.WEAK, True, "encrypt"),
    (r"modes\.ECB\b", "AES-ECB", QuantumStatus.SAFE_SYMMETRIC, False, "encrypt"),
    (r"modes\.GCM\b", "AES-GCM", QuantumStatus.SAFE_SYMMETRIC, False, "encrypt"),
    (r"PBKDF2HMAC|pbkdf2_hmac", "PBKDF2", QuantumStatus.SAFE_SYMMETRIC, False, "kdf"),
    (r'KeyPairGenerator\.getInstance\s*\(\s*"X25519"', "X25519", QuantumStatus.VULNERABLE, False, "keygen"),
    (r'KeyPairGenerator\.getInstance\s*\(\s*"DH"', "DH", QuantumStatus.VULNERABLE, False, "keygen"),
    (r'KeyPairGenerator\.getInstance\s*\(\s*"DSA"', "DSA", QuantumStatus.VULNERABLE, False, "keygen"),
    (r"SecP384r1MLKEM1024|mlkem768x25519|sntrup761x25519", "Named-Hybrid", QuantumStatus.HYBRID, False, "kem"),

    (r"Cipher\.getInstance\s*\(\s*\"DESede", "3DES", QuantumStatus.WEAK, True, "encrypt"),
    (r"hashes\.SHA1\b|SHA1\b|[\"']SHA-1[\"']", "SHA-1", QuantumStatus.WEAK, True, "hash"),
    (r"MessageDigest\.getInstance\s*\(\s*\"MD5", "MD5", QuantumStatus.WEAK, True, "hash"),
    (r"MessageDigest\.getInstance\s*\(\s*\"SHA-1", "SHA-1", QuantumStatus.WEAK, True, "hash"),
    (r"MessageDigest\.getInstance\s*\(\s*\"SHA-256", "SHA-256", QuantumStatus.SAFE_SYMMETRIC, False, "hash"),

    (r"hashlib\.sha3_256|MessageDigest\.getInstance\s*\(\s*\"SHA3-256\"", "SHA-3", QuantumStatus.SAFE_SYMMETRIC, False, "hash"),
    (r"ssl_protocols\s+.*TLSv1(?:\s|;|$)|ssl_protocols\s+.*TLSv1\.0", "TLS-1.0", QuantumStatus.VULNERABLE, True, "protocol"),
    (r"ssl_protocols\s+.*TLSv1\.1", "TLS-1.1", QuantumStatus.VULNERABLE, True, "protocol"),
    (r"ssl_protocols\s+.*TLSv1\.2", "TLS-1.2", QuantumStatus.SAFE_SYMMETRIC, False, "protocol"),
    (r"ssl_ciphers\s+.*(?:AES128-GCM|ECDHE-RSA-AES128-GCM|AES256-SHA|DES-CBC3)", "AES", QuantumStatus.SAFE_SYMMETRIC, False, "cipher"),
    (r"ssl_ciphers\s+.*DES-CBC3", "3DES", QuantumStatus.WEAK, True, "cipher"),
    (r"hashlib\.sha224|hashes\.SHA224|MessageDigest\.getInstance\s*\(\s*\"SHA-224\"", "SHA-224", QuantumStatus.SAFE_SYMMETRIC, False, "hash"),
    (r"hashlib\.sha384|hashes\.SHA384|MessageDigest\.getInstance\s*\(\s*\"SHA-384\"", "SHA-384", QuantumStatus.SAFE_SYMMETRIC, False, "hash"),
    (r"hashlib\.sha3_384|SHA3-384", "SHA3-384", QuantumStatus.SAFE_SYMMETRIC, False, "hash"),
    (r"hashlib\.sha3_512|SHA3-512", "SHA3-512", QuantumStatus.SAFE_SYMMETRIC, False, "hash"),
    (r"hashlib\.shake_128|SHAKE128|shake128", "SHAKE128", QuantumStatus.SAFE_SYMMETRIC, False, "hash"),
    (r"hashlib\.shake_256|SHAKE256|shake256", "SHAKE256", QuantumStatus.SAFE_SYMMETRIC, False, "hash"),
    (r"ripemd160|RIPEMD-160|RIPEMD160", "RIPEMD-160", QuantumStatus.WEAK, True, "hash"),
    (r"blake3|BLAKE3", "BLAKE3", QuantumStatus.SAFE_SYMMETRIC, False, "hash"),
    (r"\bSM2\b|sm2\.generate", "SM2", QuantumStatus.VULNERABLE, False, "sign"),
    (r"\bSM3\b|sm3\.digest|MessageDigest\.getInstance\s*\(\s*\"SM3\"", "SM3", QuantumStatus.SAFE_SYMMETRIC, False, "hash"),
    (r"\bSM4\b|sm4\.encrypt|Cipher\.getInstance\s*\(\s*\"SM4", "SM4", QuantumStatus.SAFE_SYMMETRIC, False, "cipher"),

    (r"hashlib\.new\s*\(\s*[\"']sha256[\"']|MessageDigest\.getInstance\s*\(\s*\"SHA256\"", "SHA-256", QuantumStatus.SAFE_SYMMETRIC, False, "hash"),
    (r"hashlib\.new\s*\(\s*[\"']sha512[\"']|MessageDigest\.getInstance\s*\(\s*\"SHA-?512\"", "SHA-512", QuantumStatus.SAFE_SYMMETRIC, False, "hash"),
    (r"sha512\.New\b|crypto\.createHash\s*\(\s*['\"]sha512['\"]", "SHA-512", QuantumStatus.SAFE_SYMMETRIC, False, "hash"),
    (r"Cipher\.getInstance\s*\(\s*\"AES/(ECB|GCM|CBC)", "AES", QuantumStatus.SAFE_SYMMETRIC, False, "cipher"),
    (r"digestmod\s*=\s*[\"']sha1[\"']", "HMAC", QuantumStatus.WEAK, True, "mac"),


    # === C# ===
    (r"RSA\.Create|RSACryptoServiceProvider", "RSA", QuantumStatus.VULNERABLE, False, "keygen"),
    (r"ECDsa\.Create|ECDiffieHellman\.Create", "ECDSA", QuantumStatus.VULNERABLE, False, "sign"),
    (r"Aes\.Create|AesGcm|AesCcm", "AES", QuantumStatus.SAFE_SYMMETRIC, False, "cipher"),
    (r"SHA256\.Create", "SHA-256", QuantumStatus.SAFE_SYMMETRIC, False, "hash"),
    (r"SHA512\.Create", "SHA-512", QuantumStatus.SAFE_SYMMETRIC, False, "hash"),
    # === Rust ===
    (r"RsaPrivateKey::new|rsa::RsaPrivateKey", "RSA", QuantumStatus.VULNERABLE, False, "keygen"),
    (r"(?<![A-Za-z0-9])P256(?![A-Za-z0-9])|p256::SecretKey|ecdsa::SigningKey", "ECDSA", QuantumStatus.VULNERABLE, False, "sign"),
    (r"Aes256Gcm|Aes128Gcm|aes_gcm::", "AES", QuantumStatus.SAFE_SYMMETRIC, False, "cipher"),
    (r"ring::signature::Ed25519KeyPair|ed25519_dalek", "Ed25519", QuantumStatus.VULNERABLE, False, "sign"),
    # === Go stdlib ===
    (r"md5\.Sum\b|crypto/md5", "MD5", QuantumStatus.WEAK, True, "hash"),
    (r"sha1\.Sum\b|crypto/sha1", "SHA-1", QuantumStatus.WEAK, True, "hash"),
    (r"sha256\.Sum256|sha256\.New\b|crypto/sha256", "SHA-256", QuantumStatus.SAFE_SYMMETRIC, False, "hash"),
    (r"sha512\.Sum512|crypto/sha512", "SHA-512", QuantumStatus.SAFE_SYMMETRIC, False, "hash"),
    (r"sha3\.|crypto/sha3", "SHA-3", QuantumStatus.SAFE_SYMMETRIC, False, "hash"),
    (r"aes\.NewCipher|crypto/aes", "AES", QuantumStatus.SAFE_SYMMETRIC, False, "cipher"),
    (r"rsa\.GenerateKey|crypto/rsa", "RSA", QuantumStatus.VULNERABLE, False, "keygen"),
    (r"ec\bdsa\.GenerateKey|elliptic\.P256|crypto/ecdsa", "ECDSA", QuantumStatus.VULNERABLE, False, "sign"),
    (r"ed25519\.GenerateKey|crypto/ed25519", "Ed25519", QuantumStatus.VULNERABLE, False, "sign"),
    (r"ecdh\.X25519|crypto/ecdh", "X25519", QuantumStatus.VULNERABLE, False, "kex"),
    (r"rc4\.NewCipher|crypto/rc4", "RC4", QuantumStatus.WEAK, True, "cipher"),
    (r"hmac\.New\b|crypto/hmac", "HMAC", QuantumStatus.SAFE_SYMMETRIC, False, "mac"),

    (r"hmac\.New|createHmac|HMAC_Init|EVP_MAC", "HMAC", QuantumStatus.SAFE_SYMMETRIC, False, "mac"),
    (r"pbkdf2\.|pbkdf2Sync|PKCS5_PBKDF2|EVP_PKEY_CTX_set_pbkdf2", "PBKDF2", QuantumStatus.SAFE_SYMMETRIC, False, "kdf"),
    (r"DES_set_key|EVP_des_cbc", "DES", QuantumStatus.WEAK, True, "cipher"),
    (r"\bdsa\.GenerateKey|DSA_generate_key", "DSA", QuantumStatus.VULNERABLE, False, "keygen"),
    (r"dh\.GenerateParameters|DH_generate_parameters|createDiffieHellman", "DH", QuantumStatus.VULNERABLE, False, "kex"),
    (r"chacha20poly1305|EVP_chacha20_poly1305|chacha20-poly1305", "ChaCha20-Poly1305", QuantumStatus.SAFE_SYMMETRIC, False, "cipher"),
    (r"ed25519\.GenerateKey|EVP_PKEY_ED25519|generateKeyPairSync\s*\(\s*[\"']ed25519", "Ed25519", QuantumStatus.VULNERABLE, False, "sign"),
    (r"ecdh\.X25519|EVP_PKEY_X25519|generateKeyPairSync\s*\(\s*[\"']x25519", "X25519", QuantumStatus.VULNERABLE, False, "kex"),
    (r"TLS_RSA_WITH_|tls\.Config|SSL_CTX_set_cipher_list", "TLS", QuantumStatus.WEAK, True, "protocol"),
    (r"subtle\.digest\s*\(\s*[\"']SHA-1|subtle\.generateKey", "SHA-1", QuantumStatus.WEAK, True, "hash"),

    (r"ssl_ciphers\s+.*(ECDHE-RSA-AES|AES128-GCM|AES256-SHA|DES-CBC3)", "AES", QuantumStatus.SAFE_SYMMETRIC, False, "cipher"),
    (r"CipherString\s*=\s*DEFAULT", "OpenSSL-Config", QuantumStatus.WEAK, True, "config"),
    (r"MinProtocol\s*=\s*TLSv1(?![\d.])", "TLS-1.0", QuantumStatus.WEAK, True, "protocol"),
    (r"\"kty\"\s*:\s*\"EC\"", "ECC-P-256", QuantumStatus.VULNERABLE, False, "key"),
    (r"\"crv\"\s*:\s*\"P-256\"", "ECC-P-256", QuantumStatus.VULNERABLE, False, "key"),
    (r"\"crv\"\s*:\s*\"P-384\"", "ECC-P-384", QuantumStatus.VULNERABLE, False, "key"),

    (r"mlkem\.GenerateKey512|mlkem\.NewDecapsulationKey512", "ML-KEM-512", QuantumStatus.PQC, False, "kem"),
    (r"mlkem\.GenerateKey768|mlkem\.NewDecapsulationKey768", "ML-KEM-768", QuantumStatus.PQC, False, "kem"),
    (r"mlkem\.GenerateKey1024|mlkem\.NewDecapsulationKey1024", "ML-KEM-1024", QuantumStatus.PQC, False, "kem"),

    (r"tls\.TLS_AES_(?:128_GCM_SHA256|256_GCM_SHA384|128_CCM)|[\"']TLS_AES_(?:128_GCM_SHA256|256_GCM_SHA384)", "AES", QuantumStatus.SAFE_SYMMETRIC, False, "cipher"),
    (r"tls\.TLS_CHACHA20_POLY1305_SHA256|[\"']TLS_CHACHA20_POLY1305_SHA256[\"']", "ChaCha20-Poly1305", QuantumStatus.SAFE_SYMMETRIC, False, "cipher"),

    # === Envoy / PostgreSQL ===
    (r"tls_minimum_protocol_version:\s*TLSv1_0|ssl_min_protocol_version\s*=\s*\"TLSv1\"", "TLS-1.0", QuantumStatus.WEAK, True, "protocol"),
    (r"cipher_suites:.*AES|ssl_ciphers\s*=", "AES", QuantumStatus.SAFE_SYMMETRIC, False, "cipher"),
    (_TLS_CERT_FIELDS, "X509-Cert", QuantumStatus.VULNERABLE, False, "cert"),
    (r"ssl_cert_file", "X509-Cert", QuantumStatus.VULNERABLE, False, "cert"),

    # === Terraform / CloudFormation ===
    (r"CustomerMasterKeySpec\s*=\s*\"RSA", "RSA", QuantumStatus.VULNERABLE, False, "key"),
    (r"aws_acm_certificate|AWS::CertificateManager::Certificate", "X509-Cert", QuantumStatus.VULNERABLE, False, "cert"),
    (r"minimum_protocol_version\s*=\s*\"TLSv1", "TLS-1.0", QuantumStatus.WEAK, True, "protocol"),
    (r"KeySpec:\s*RSA_2048|KeyAlgorithm:\s*RSA", "RSA", QuantumStatus.VULNERABLE, False, "key"),

    # === Python stdlib ===
    (r"hashlib\.md5\b", "MD5", QuantumStatus.WEAK, True, "hash"),
    (r"hashlib\.sha1\b", "SHA-1", QuantumStatus.WEAK, True, "hash"),
    (r'hashlib\.new\s*\(\s*["\']sha1["\']', "SHA-1", QuantumStatus.WEAK, True, "hash"),
    (r"hashlib\.sha256\b", "SHA-256", QuantumStatus.SAFE_SYMMETRIC, False, "hash"),
    (r"hashlib\.sha512\b", "SHA-512", QuantumStatus.SAFE_SYMMETRIC, False, "hash"),
    (r"hashlib\.blake2", "BLAKE2", QuantumStatus.SAFE_SYMMETRIC, False, "hash"),
    # === Java / Kotlin ===
    (r'Cipher\.getInstance\s*\(\s*"AES/ECB', "AES", QuantumStatus.SAFE_SYMMETRIC, False, "encrypt"),
    (r'Cipher\.getInstance\s*\(\s*"AES/GCM', "AES-GCM", QuantumStatus.SAFE_SYMMETRIC, False, "encrypt"),
    (r'Cipher\.getInstance\s*\(\s*"RSA', "RSA", QuantumStatus.VULNERABLE, False, "encrypt"),
    (r'Cipher\.getInstance\s*\(\s*"DES(?!ede)', "DES", QuantumStatus.WEAK, True, "encrypt"),
    (r'Cipher\.getInstance\s*\(\s*"DESede', "3DES", QuantumStatus.WEAK, True, "encrypt"),
    (r'Signature\.getInstance\s*\(\s*"SHA256withRSA', "RSA", QuantumStatus.VULNERABLE, False, "sign"),
    (r'Signature\.getInstance\s*\(\s*"SHA1withRSA', "RSA", QuantumStatus.VULNERABLE, False, "sign"),
    (r'Signature\.getInstance\s*\(\s*"SHA256withECDSA', "ECDSA", QuantumStatus.VULNERABLE, False, "sign"),
    (r'Signature\.getInstance\s*\(\s*"Ed25519', "Ed25519", QuantumStatus.VULNERABLE, False, "sign"),
    (r'MessageDigest\.getInstance\s*\(\s*"MD5', "MD5", QuantumStatus.WEAK, True, "hash"),
    (r'MessageDigest\.getInstance\s*\(\s*"SHA-1', "SHA-1", QuantumStatus.WEAK, True, "hash"),
    (r'MessageDigest\.getInstance\s*\(\s*"SHA-256', "SHA-256", QuantumStatus.SAFE_SYMMETRIC, False, "hash"),
    (r'KeyPairGenerator\.getInstance\s*\(\s*"RSA', "RSA", QuantumStatus.VULNERABLE, False, "keygen"),
    (r'KeyPairGenerator\.getInstance\s*\(\s*"EC', "ECDSA", QuantumStatus.VULNERABLE, False, "keygen"),
    # === Go ===
    (r"rsa\.GenerateKey", "RSA", QuantumStatus.VULNERABLE, False, "keygen"),
    (r"ec\bdsa\.GenerateKey", "ECDSA", QuantumStatus.VULNERABLE, False, "keygen"),
    (r"ed25519\.GenerateKey", "Ed25519", QuantumStatus.VULNERABLE, False, "keygen"),
    (r"sha1\.New\b", "SHA-1", QuantumStatus.WEAK, True, "hash"),
    (r"md5\.New\b", "MD5", QuantumStatus.WEAK, True, "hash"),
    (r"sha256\.New\b", "SHA-256", QuantumStatus.SAFE_SYMMETRIC, False, "hash"),
    (r"aes\.NewCipher", "AES", QuantumStatus.SAFE_SYMMETRIC, False, "encrypt"),
    # === JavaScript / Node / WebCrypto ===
    (r"crypto\.createSign\s*\(\s*['\"]RSA-", "RSA", QuantumStatus.VULNERABLE, False, "sign"),
    (r"crypto\.createSign\s*\(\s*['\"]sha256", "SHA-256", QuantumStatus.SAFE_SYMMETRIC, False, "sign"),
    (r"crypto\.createHash\s*\(\s*['\"]sha1['\"]", "SHA-1", QuantumStatus.WEAK, True, "hash"),
    (r"crypto\.createHash\s*\(\s*['\"]md5['\"]", "MD5", QuantumStatus.WEAK, True, "hash"),
    (r"crypto\.createHash\s*\(\s*['\"]sha256['\"]", "SHA-256", QuantumStatus.SAFE_SYMMETRIC, False, "hash"),
    (r"subtle\.generateKey\s*\(\s*\{\s*name:\s*['\"]RSA-", "RSA", QuantumStatus.VULNERABLE, False, "keygen"),
    (r"subtle\.generateKey\s*\(\s*\{\s*name:\s*['\"]ECDSA", "ECDSA", QuantumStatus.VULNERABLE, False, "keygen"),
    (r"subtle\.generateKey\s*\(\s*\{\s*name:\s*['\"]ECDH", "ECDH", QuantumStatus.VULNERABLE, False, "keygen"),

    (r"generateKeyPairSync\s*\(\s*[\"']rsa[\"']", "RSA", QuantumStatus.VULNERABLE, False, "keygen"),
    (r"generateKeyPairSync\s*\(\s*[\"']ec[\"']", "ECDSA", QuantumStatus.VULNERABLE, False, "keygen"),
    (r"createCipheriv\s*\(\s*[\"']aes-128-cbc", "AES", QuantumStatus.SAFE_SYMMETRIC, False, "cipher"),
    (r"createCipheriv\s*\(\s*[\"']aes-256-gcm", "AES", QuantumStatus.SAFE_SYMMETRIC, False, "cipher"),
    (r"createHash\s*\(\s*[\"']sha256[\"']", "SHA-256", QuantumStatus.SAFE_SYMMETRIC, False, "hash"),
    (r"createHash\s*\(\s*[\"']sha3-256[\"']", "SHA-3", QuantumStatus.SAFE_SYMMETRIC, False, "hash"),
    (r"createHmac\s*\(\s*[\"']sha256[\"']", "HMAC", QuantumStatus.SAFE_SYMMETRIC, False, "mac"),
    (r"pbkdf2Sync|pbkdf2\s*\(", "PBKDF2", QuantumStatus.SAFE_SYMMETRIC, False, "kdf"),

    (r"\"algorithm\"\s*:\s*\"AES\"", "AES", QuantumStatus.SAFE_SYMMETRIC, False, "cipher"),
    (r"digestmod\s*=\s*[\"']sha1[\"']", "HMAC", QuantumStatus.WEAK, True, "mac"),

    (r"\[\"s\",\s*\"ha\",\s*\"1\"\]", "SHA-1", QuantumStatus.WEAK, True, "hash"),
    (r"chr\(65,\s*69,\s*83\)|map\(chr,\s*\(65,\s*69,\s*83\)\)", "AES", QuantumStatus.SAFE_SYMMETRIC, False, "cipher"),

    (r"subtle\.generateKey[\s\S]{0,80}RSA-PSS|name:\s*[\"']RSA-PSS", "RSA", QuantumStatus.VULNERABLE, False, "keygen"),
    (r"subtle\.digest\s*\(\s*[\"']SHA-1", "SHA-1", QuantumStatus.WEAK, True, "hash"),
    (r"createCipheriv\s*\(\s*[\"']chacha20-poly1305", "ChaCha20-Poly1305", QuantumStatus.SAFE_SYMMETRIC, False, "cipher"),
    (r"createHmac\s*\(\s*[\"']sha256", "HMAC", QuantumStatus.SAFE_SYMMETRIC, False, "mac"),
    (r"pbkdf2Sync\s*\(", "PBKDF2", QuantumStatus.SAFE_SYMMETRIC, False, "kdf"),
    

    (r"createCipheriv\s*\(\s*[\"']des-ede3", "3DES", QuantumStatus.WEAK, True, "cipher"),
    (r"createCipheriv\s*\(\s*[\"'](?:aes-256-cbc|aes-128-gcm)", "AES", QuantumStatus.SAFE_SYMMETRIC, False, "cipher"),
    (r"getDiffieHellman\s*\(", "DH", QuantumStatus.VULNERABLE, False, "kex"),
    (r"generateKeyPairSync\s*\(\s*[\"']ed25519", "Ed25519", QuantumStatus.VULNERABLE, False, "sign"),
    (r"subtle\.importKey|subtle\.sign\s*\(", "WebCrypto", QuantumStatus.VULNERABLE, False, "sign"),
    # === C / OpenSSL ===
    (r"EVP_PKEY_RSA", "RSA", QuantumStatus.VULNERABLE, False, "key"),
    (r"EVP_PKEY_EC", "ECDSA", QuantumStatus.VULNERABLE, False, "key"),
    (r"EVP_sha1\b", "SHA-1", QuantumStatus.WEAK, True, "hash"),
    (r"EVP_md5\b", "MD5", QuantumStatus.WEAK, True, "hash"),
    (r"EVP_sha256\b", "SHA-256", QuantumStatus.SAFE_SYMMETRIC, False, "hash"),
    (r"EVP_sha3_256\b", "SHA3-256", QuantumStatus.SAFE_SYMMETRIC, False, "hash"),
    (r"EVP_aes_128_ecb|EVP_aes_128_cbc", "AES", QuantumStatus.SAFE_SYMMETRIC, False, "cipher"),
    (r"EVP_des_ede3|DES_ede3", "3DES", QuantumStatus.WEAK, True, "cipher"),
    (r"EVP_PKEY_X25519|EVP_PKEY_ED25519", "X25519", QuantumStatus.VULNERABLE, False, "kex"),

    (r"EVP_aes_256_gcm", "AES-GCM", QuantumStatus.SAFE_SYMMETRIC, False, "encrypt"),
    (r"RSA_generate_key", "RSA", QuantumStatus.VULNERABLE, False, "keygen"),
    # === Config / PEM / SSH / TLS ===
    (r"-----BEGIN RSA PRIVATE KEY-----", "RSA", QuantumStatus.VULNERABLE, False, "key"),
    (r"-----BEGIN EC PRIVATE KEY-----", "ECDSA", QuantumStatus.VULNERABLE, False, "key"),
    (r"-----BEGIN PRIVATE KEY-----", "PKCS8", QuantumStatus.UNKNOWN, False, "key"),
    (r"KexAlgorithms\s+.*curve25519", "X25519", QuantumStatus.VULNERABLE, False, "kex"),
    (r"KexAlgorithms\s+.*diffie-hellman", "DH", QuantumStatus.VULNERABLE, False, "kex"),
    (r"KexAlgorithms\s+.*ecdh", "ECDH", QuantumStatus.VULNERABLE, False, "kex"),
    (r"HostKeyAlgorithms\s+.*ssh-rsa", "RSA", QuantumStatus.VULNERABLE, False, "hostkey"),
    (r"HostKeyAlgorithms\s+.*ecdsa", "ECDSA", QuantumStatus.VULNERABLE, False, "hostkey"),
    (r"ssl_protocols\s+.*TLSv1\.[01]", "TLS1.0/1.1", QuantumStatus.WEAK, True, "protocol"),
    (r"MinProtocol\s*=\s*TLSv1\.[01]", "TLS1.0/1.1", QuantumStatus.WEAK, True, "protocol"),

    # PQC asset configs — name the group on the line
    (r"ssl_ecdh_curve\s+.*X25519MLKEM768|Groups\s*=\s*.*X25519MLKEM768", "X25519MLKEM768", QuantumStatus.HYBRID, False, "kem"),
    (r"Groups\s*=\s*.*SecP384r1MLKEM1024", "SecP384r1MLKEM1024", QuantumStatus.HYBRID, False, "kem"),
    (r"KexAlgorithms\s+.*mlkem768x25519", "X25519MLKEM768", QuantumStatus.HYBRID, False, "kex"),
    (r"sntrup761x25519", "sntrup761x25519", QuantumStatus.HYBRID, False, "kex"),
    (r"ssl_protocols\s+.*TLSv1\.3|MinProtocol\s*=\s*TLSv1\.3", "TLS-1.3", QuantumStatus.SAFE_SYMMETRIC, False, "protocol"),
    (r"Ciphers\s+.*chacha20-poly1305", "ChaCha20-Poly1305", QuantumStatus.SAFE_SYMMETRIC, False, "cipher"),

    # Classical companions on the same hybrid/config line
    (r"ssl_ecdh_curve\s+\S*X25519(?:[:\s;]|$)", "X25519", QuantumStatus.VULNERABLE, False, "kex"),
    (r"ssl_ecdh_curve\s+.*prime256v1|Groups\s*=\s*.*prime256v1|\bsecp256r1\b", "ECC-P-256", QuantumStatus.VULNERABLE, False, "kex"),
    (r"Groups\s*=\s*.*\bsecp384r1\b|ssl_ecdh_curve\s+.*\bsecp384r1\b", "ECC-P-384", QuantumStatus.VULNERABLE, False, "kex"),
    # === PQC / Hybrid (NIST FIPS 203/204/205 + others) ===
    # ML-KEM (FIPS 203, formerly Kyber)
    (r"\bml-?kem-?512\b|\bkyber512\b", "ML-KEM-512", QuantumStatus.PQC, False, "kem"),
    (r"\bml-?kem-?768\b|\bkyber768\b", "ML-KEM-768", QuantumStatus.PQC, False, "kem"),
    (r"\bml-?kem-?1024\b|\bkyber1024\b", "ML-KEM-1024", QuantumStatus.PQC, False, "kem"),
    (r"\bml-?kem\b|\bkyber\b", "ML-KEM", QuantumStatus.PQC, False, "kem"),
    # ML-DSA (FIPS 204, formerly Dilithium)
    (r"\bml-?dsa-?44\b|\bdilithium2\b", "ML-DSA-44", QuantumStatus.PQC, False, "sign"),
    (r"\bml-?dsa-?65\b|\bdilithium3\b", "ML-DSA-65", QuantumStatus.PQC, False, "sign"),
    (r"\bml-?dsa-?87\b|\bdilithium5\b", "ML-DSA-87", QuantumStatus.PQC, False, "sign"),
    (r"\bml-?dsa\b|\bmldsa\b|\bdilithium\b", "ML-DSA", QuantumStatus.PQC, False, "sign"),
    # SLH-DSA (FIPS 205, formerly SPHINCS+)
    (r"\bslh-?dsa\b|\bslhdsa\b|\bsphincs\+?\b|slhdsa_", "SLH-DSA", QuantumStatus.PQC, False, "sign"),
    # Config lines the residual misses named.
    (r"HostKeyAlgorithms\s+.*ssh-rsa", "RSA", QuantumStatus.VULNERABLE, False, "config"),
    (r"default_md\s*=\s*sha1", "SHA-1", QuantumStatus.WEAK, True, "hash"),
    (r"ike=3des|3des-sha1", "3DES", QuantumStatus.WEAK, True, "cipher"),

    # LMS and XMSS: stateful hash-based signatures, used for firmware.

    # TypeScript and C# forms the corpus uses.
    (r"createCipheriv\s*\(\s*[\"']aes-256-cbc", "AES", QuantumStatus.SAFE_SYMMETRIC, False, "cipher"),
    (r"createCipheriv\s*\(\s*[\"']des-ede3", "3DES", QuantumStatus.WEAK, True, "cipher"),
    (r"SHA384\.Create|SHA384Managed", "SHA-384", QuantumStatus.SAFE_SYMMETRIC, False, "hash"),
    (r"TripleDES\.Create|TripleDESCryptoServiceProvider", "3DES", QuantumStatus.WEAK, True, "cipher"),
    (r"RSACryptoServiceProvider|RSA\.Create", "RSA", QuantumStatus.VULNERABLE, False, "sign"),

    # Asset and indirection forms.
    (r"BEGIN (?:RSA |EC )?PRIVATE KEY", "Private-Key", QuantumStatus.VULNERABLE, False, "key"),
    (r"functools\.partial\s*\(\s*hmac\.new", "HMAC", QuantumStatus.WEAK, True, "mac"),
    (r"\bLMS(?:[_-]|\b)|lms_verify|LMSigParameters|LMOTS_", "LMS", QuantumStatus.PQC, False, "sign"),
    (r"\bTEA_DELTA\b|\bdelta\s*=\s*0x9E3779B9\b|0x9E3779B9.*\bTEA\b|\bTEA\b.*0x9E3779B9|\btea(?:_?delta)?\b", "TEA", QuantumStatus.WEAK, True, "cipher"),
    (r"\bXMSS(?:[_-]|\b)|XMSSParameterSpec", "XMSS", QuantumStatus.PQC, False, "sign"),
    # FN-DSA (FIPS 206 draft, formerly Falcon)
    (r"\bfn-?dsa\b|\bfalcon\b", "FN-DSA", QuantumStatus.PQC, False, "sign"),
    # Other candidates / backups
    (r"\bhqc\b", "HQC", QuantumStatus.PQC, False, "kem"),
    (r"\bclassic\s*mceliece\b|\bmceliece\b", "Classic-McEliece", QuantumStatus.PQC, False, "kem"),
    (r"\bbike\b", "BIKE", QuantumStatus.PQC, False, "kem"),
    # Hybrids
    (r"X25519MLKEM768|x25519.*ml-?kem|mlkem768x25519", "X25519MLKEM768", QuantumStatus.HYBRID, False, "kem"),
    (r"secp256r1.*ml-?dsa|ml-?dsa.*secp256r1", "Hybrid-Sign", QuantumStatus.HYBRID, False, "sign"),
    # === More library / API patterns ===
    # OpenSSL / libcrypto style
    (r"EVP_PKEY_RSA|NID_rsaEncryption|RSA_generate_key", "RSA", QuantumStatus.VULNERABLE, False, "keygen"),
    (r"EVP_PKEY_EC|NID_X9_62_id_ecPublicKey|EC_KEY_generate_key", "ECDSA", QuantumStatus.VULNERABLE, False, "keygen"),
    (r"OSSL_PKEY_PARAM_ML_KEM|EVP_PKEY_ML_KEM|NID_ML_KEM", "ML-KEM", QuantumStatus.PQC, False, "kem"),
    (r"OSSL_PKEY_PARAM_ML_DSA|EVP_PKEY_ML_DSA|NID_ML_DSA", "ML-DSA", QuantumStatus.PQC, False, "sign"),
    # liboqs
    (r"OQS_KEM_alg_ml_kem|OQS_SIG_alg_ml_dsa|oqs\.KeyEncapsulation", "liboqs-PQC", QuantumStatus.PQC, False, "pqc"),
    # Java BouncyCastle / JCA
    (r"MLKEMParameterSpec|MLDSAParameterSpec|SPHINCSPlusParameterSpec", "Java-PQC", QuantumStatus.PQC, False, "pqc"),
    (r"KeyPairGenerator\.getInstance\(\"ML-KEM\"|\"ML-DSA\"|\"SLH-DSA\"", "Java-PQC", QuantumStatus.PQC, False, "pqc"),
    # Go
    (r"circl/kem/mlkem|circl/sign/mldsa|circl/sign/slhdsa", "Go-CIRCL-PQC", QuantumStatus.PQC, False, "pqc"),
    # BoringSSL / AWS-LC style (similar to OpenSSL)
    (r"EVP_PKEY_KYBER|NID_KYBER", "Kyber-prestandard", QuantumStatus.PQC, False, "kem"),
    # === Hybrid validation helpers ===
    (r"hybrid.*(?:ml-?kem|ml-?dsa)|(?:ml-?kem|ml-?dsa).*hybrid", "Hybrid-PQC", QuantumStatus.HYBRID, False, "hybrid"),
    (r"x25519mlkem|p256_mlkem|secp256r1_mldsa", "Hybrid-Named", QuantumStatus.HYBRID, False, "hybrid"),
    # === Certificates & TLS / SSH configs ===
    (r"-----BEGIN CERTIFICATE-----", "X509-Cert", QuantumStatus.UNKNOWN, False, "cert"),
    (r"-----BEGIN RSA PRIVATE KEY-----|-----BEGIN EC PRIVATE KEY-----", "Private-Key", QuantumStatus.VULNERABLE, False, "key"),
    # Load balancer and proxy config that is checked in. The negotiated
    # suite on the wire is still out of scope.
    (r"ssl_ciphers\s+.*(?:3DES|RC4|DES)", "Weak-Cipher", QuantumStatus.WEAK, True, "cipher"),
    (r"ssl_protocols\s+.*TLSv1(?:\.0|\.1)?(?!\.\d)\b", "TLS-1.0", QuantumStatus.VULNERABLE, False, "protocol"),
    (r"ciphers\s+.*(?:3DES|RC4)|ssl-default-bind-ciphers", "Weak-Cipher", QuantumStatus.WEAK, True, "cipher"),
    # nginx / Apache

    (r"ssl_certificate\s+|SSLCertificateFile|ssl_certificate_key", "TLS-Cert-Config", QuantumStatus.UNKNOWN, False, "config"),
    (r"ssl_protocols\s+.*TLSv1\.[01]|SSLProtocol\s+.*TLSv1\.[01]", "TLS-Weak-Protocol", QuantumStatus.WEAK, True, "protocol"),
    (r"ssl_ciphers\s+.*(?:RC4|DES|3DES|NULL|EXPORT|MD5)", "TLS-Weak-Cipher", QuantumStatus.WEAK, True, "cipher"),
    (r"ssl_ciphers\s+.*(?:ECDHE|DHE).*AES", "TLS-Classical-Cipher", QuantumStatus.VULNERABLE, False, "cipher"),
    (r"\b(?:cipher|algorithm)\s*[:=]\s*[\"']?AES[-_/](?:128|192|256)[-_/](?:ECB|GCM|CBC)\b", "AES", QuantumStatus.SAFE_SYMMETRIC, False, "cipher"),
    # OpenSSL config
    (r"MinProtocol\s*=\s*TLSv1\.[01]|CipherString\s*=.*DEFAULT", "OpenSSL-Config", QuantumStatus.WEAK, True, "config"),
    # sshd_config — weak KEX
    (r"KexAlgorithms\s+.*(?:diffie-hellman-group1-sha1|diffie-hellman-group14-sha1|diffie-hellman-group-exchange-sha1)", "SSH-Weak-Kex", QuantumStatus.WEAK, True, "kex"),
    (r"KexAlgorithms\s+.*diffie-hellman-group14-sha256", "SSH-Legacy-Kex", QuantumStatus.WEAK, True, "kex"),
    # sshd_config — classical (quantum-vulnerable) KEX
    (r"KexAlgorithms\s+.*(?:curve25519-sha256|ecdh-sha2-nistp|diffie-hellman-group16|diffie-hellman-group18)", "SSH-Classical-Kex", QuantumStatus.VULNERABLE, False, "kex"),
    # sshd_config — weak ciphers
    (r"Ciphers\s+.*(?:3des-cbc|aes128-cbc|aes192-cbc|aes256-cbc|arcfour|blowfish-cbc|cast128-cbc)", "SSH-Weak-Cipher", QuantumStatus.WEAK, True, "cipher"),
    (r"Ciphers\s+.*(?:chacha20-poly1305|aes128-gcm|aes256-gcm|aes128-ctr|aes256-ctr)", "SSH-Modern-Cipher", QuantumStatus.SAFE_SYMMETRIC, False, "cipher"),
    # sshd_config — weak MACs
    (r"MACs\s+.*(?:hmac-md5|hmac-sha1|hmac-sha1-96|umac-64)", "SSH-Weak-MAC", QuantumStatus.WEAK, True, "mac"),
    # Host keys
    (r"HostKeyAlgorithms\s+.*(?:ssh-rsa|ssh-dss|ecdsa-sha2)", "SSH-Classical-HostKey", QuantumStatus.VULNERABLE, False, "hostkey"),
    (r"HostKeyAlgorithms\s+.*ssh-ed25519", "SSH-Ed25519-HostKey", QuantumStatus.VULNERABLE, False, "hostkey"),
    # PQC hybrid
    (r"KexAlgorithms\s+.*(?:sntrup761|mlkem|kyber)", "SSH-PQC-Kex", QuantumStatus.HYBRID, False, "kex"),
    # Java security properties
    (r"jdk\.tls\.disabledAlgorithms|jdk\.certpath\.disabledAlgorithms", "Java-TLS-Policy", QuantumStatus.UNKNOWN, False, "config"),
    # Dependency hints
    
]


COMPILED = [(re.compile(pat, re.IGNORECASE), fam, status, weak, role) for pat, fam, status, weak, role in PATTERNS]

SKIP_DIRS = {".git", "node_modules", "__pycache__", ".venv", "venv", "dist", "build", "target"}
# Where a build puts what ships. Source files here are copies and stay skipped; a minified bundle
# is the only form its code exists in, so it is read.
BUILD_OUTPUT_DIRS = {"dist", "build", "target"}
PROJECT_CONSTS: dict[str, str] = {}
SKIP_EXTS = {
    ".png", ".jpg", ".jpeg", ".gif", ".pdf", ".zip", ".tar", ".gz",
    ".so", ".dll", ".exe", ".md", ".rst",
} | ARTIFACT_SUFFIXES




def _int_constants(lines: list[str]) -> dict[str, str]:
    consts = {}
    pat = re.compile(r"([A-Z_][A-Z0-9_]*)\s*=\s*(\d+)\b")
    for line in lines:
        for m in pat.finditer(line):
            consts[m.group(1)] = m.group(2)
    return consts


def _string_constants(lines: list[str]) -> dict[str, str]:
    """Find string constants, supported defaults, and enum constructor values."""
    consts = {}
    assign = re.compile(
        r"(?:(?:public|private|static|final)\s+)*String\s+([A-Z_][A-Z0-9_]*)\s*=\s*[\"']([^\"']+)[\"']"
        r"|([A-Z_][A-Z0-9_]*)\s*=\s*[\"']([^\"']+)[\"']"
        r"|([A-Z_][A-Z0-9_]*)\s*=\s*os\.environ\.get\(\s*[\"'][^\"']+[\"']\s*,\s*[\"']([^\"']+)[\"']"
        r"|([A-Z_][A-Z0-9_]*)\s*=\s*System\.getProperty\(\s*[\"'][^\"']+[\"']\s*,\s*[\"']([^\"']+)[\"']"
    )
    enum = re.compile(r"([A-Z_][A-Z0-9_]*)\s*\(\s*[\"']([^\"']+)[\"']\s*\)")
    for line in lines:
        for m in assign.finditer(line):
            name = m.group(1) or m.group(3) or m.group(5) or m.group(7)
            val = m.group(2) or m.group(4) or m.group(6) or m.group(8)
            if name and val:
                consts[name] = val
        for m in enum.finditer(line):
            consts[m.group(1)] = m.group(2)
    return consts


def _expand_constants(line: str, consts: dict[str, str]) -> str:
    if not consts:
        return line
    # Do not rewrite the definition line itself.
    if re.search(r"^\s*(?:(?:public|private|static|final)\s+)*String\s+[A-Z_]", line) or re.search(r"^\s*[A-Z_][A-Z0-9_]*\s*=", line):
        return line
    out = line
    for name, val in consts.items():
        if name in out:
            out = re.sub(rf"(?:\w+\.)?\b{name}\b(?!\s*\()(?:\.\w+)*", f'\"{val}\"', out)
    # Collapse "A" + "/" + "B" into "A/B" so DESede/CBC matches.
    out = re.sub(r'"([^"]+)"\s*\+\s*"/"\s*\+\s*"([^"]+)"(?:\s*\+\s*"/"\s*\+\s*"([^"]+)")?',
                 lambda m: '"' + "/".join(p for p in m.groups() if p) + '"', out)
    return out


def _alias_map(lines: list[str]) -> dict[str, str]:
    aliases = {}
    for line in lines:
        m = re.search(r"import\s+([\w.]+)\s+as\s+(\w+)", line)
        if m:
            aliases[m.group(2)] = m.group(1).split(".")[-1]
    return aliases


def scan_path(root: Path) -> Iterator[Finding]:
    """Scan a directory tree for cryptographic patterns."""
    global PROJECT_CONSTS
    PROJECT_CONSTS = {}
    reset()
    used('source')
    root_real = root.resolve()
    for path in root.rglob("*"):
        if path.is_symlink():
            try:
                if not path.resolve().is_relative_to(root_real):
                    continue
            except Exception:
                continue
        if path.is_file() and path.suffix.lower() in {".py", ".java", ".kt"} and not any(part in SKIP_DIRS for part in path.parts):
            try:
                PROJECT_CONSTS.update(_string_constants(path.read_text(encoding="utf-8", errors="ignore").splitlines()))
            except Exception:
                continue
    finding_id = 0
    python_sources = {}
    terraform_files = {}
    yaml_tls = YamlTlsInventory()
    for path in root.rglob("*"):
        if not path.is_file():
            continue
        if path.is_symlink():
            try:
                if not path.resolve().is_relative_to(root.resolve()):
                    skip(str(path.relative_to(root)), "symlink leaves the tree")
                    continue
            except Exception:
                skip(str(path), "symlink could not be resolved")
                continue
        saw_file()
        relative = path.relative_to(root)
        rel_parts = relative.parts[:-1]
        skipped_dirs = {part for part in rel_parts if part in SKIP_DIRS}
        bundle = None
        if skipped_dirs:
            directory = next(parent for parent in reversed(relative.parents) if parent.name in skipped_dirs)
            if not (skipped_dirs <= BUILD_OUTPUT_DIRS and path.suffix.lower() in minified.JS_SUFFIXES):
                excluded("source_config", directory.as_posix(), "Directory excluded from source pattern inspection")
                continue
            try:
                bundle = path.read_text(encoding="utf-8", errors="ignore")
            except Exception:
                continue
            if not minified.is_minified(path.name, bundle):
                excluded("source_config", directory.as_posix(), "Directory excluded from source pattern inspection")
                continue
        if path.suffix.lower() in SKIP_EXTS:
            excluded("source_config", relative.as_posix(), "File type excluded from source pattern inspection")
            continue
        if is_binary(path):
            # An ELF binary is read by the artifact pass (imports, strings, Go functions), so it is
            # not a skipped file. Other binaries are still listed as not read.
            if path.suffix.lower() in DER_CERT_SUFFIXES:
                for extra in inspect_pem(path, root, binary=True):
                    finding_id += 1
                    extra.id = f"QCI-{finding_id:04d}"
                    yield extra
            elif not is_elf(path):
                skip(str(path.relative_to(root)), "binary")
            continue
        try:
            text = path.read_text(encoding="utf-8", errors="ignore")
        except Exception:
            excluded("source_config", relative.as_posix(), "File could not be read for source inspection")
            continue
        inspected("source_config", relative.as_posix())

        if path.suffix == ".py" and not path.is_symlink():
            python_sources[path.relative_to(root)] = text
        if path.suffix.lower() == ".tf" or path.name.lower().endswith(".tf.json"):
            terraform_files[path] = text
        lines = text.splitlines()
        structured_tls_lines = yaml_tls.inspect(path, root, text)
        node_aes_lines = set()
        for extra in node_cipher.inspect_aes(path, root, text, lines):
            node_aes_lines.add(extra.evidence_line)
            finding_id += 1
            extra.id = f"QCI-{finding_id:04d}"
            yield extra
        for extra in chain(
            direct_api.inspect_calls(path, root, text, lines),
            configured.inspect_preferences(path, root, text, lines),
        ):
            finding_id += 1
            extra.id = f"QCI-{finding_id:04d}"
            yield extra
        ipsec_families: dict[int, set[str]] = {}
        for extra in ipsec.inspect_proposals(path, root, lines):
            used("ipsec")
            ipsec_families.setdefault(extra.evidence_line or 0, set()).add(extra.family)
            finding_id += 1
            extra.id = f"QCI-{finding_id:04d}"
            yield extra
        # A minified bundle is one long line with the crypto names shortened: split it into
        # statements and put the names back. line_map keeps each statement's line in the file.
        line_map = None
        if path.suffix.lower() in minified.JS_SUFFIXES and minified.is_minified(path.name, text):
            lines, line_map = minified.expand(text)
        local_integers = _int_constants(lines)
        # Local integers shadow project strings even when too short to be key sizes.
        project_strings = {name: value for name, value in PROJECT_CONSTS.items() if name not in local_integers}
        key_sizes = {name: value for name, value in local_integers.items() if 3 <= len(value) <= 5}
        consts = {**project_strings, **_string_constants(lines), **key_sizes}
        aliases = _alias_map(lines)
        in_pem = False
        for index, line in enumerate(lines):
            line_no = line_map[index] if line_map else index + 1
            if line_no in structured_tls_lines:
                continue
            stripped = line.strip()
            # The body of a PEM block is base64. Two letters of it can spell "DH"; they mean nothing.
            if stripped.startswith("-----BEGIN "):
                in_pem = True
            elif stripped.startswith("-----END "):
                in_pem = False
                continue
            elif in_pem and re.fullmatch(r"[A-Za-z0-9+/=]+", stripped):
                continue
            # Skip pure comments and empty lines to reduce false positives
            # Do not skip PEM headers (-----BEGIN...)
            if not stripped:
                continue
            if stripped.startswith(("#", "//", "/*", "*", '"""', "'''")) and not stripped.startswith("-----"):
                continue
            if stripped.startswith("--") and not stripped.startswith("-----"):
                continue
            # Skip lines that are only documentation strings mentioning algorithms
            if stripped.startswith(('"""', "'''", '"', "'")) and any(
                kw in stripped.lower() for kw in ("example", "do not", "comment", "documentation")
            ):
                continue

            if line.strip().startswith("import ") or line.strip().startswith("from "):
                continue
            # Remove inline comments before matching (Python/JS style)
            code_part = _expand_constants(line, consts)
            # Join adjacent string literals. "s"+"ha"+"1" is sha1. Base64 and
            # character codes are still out of scope.
            code_part = re.sub(r'["\']([^"\']*)["\']\s*\+\s*["\']([^"\']*)["\']', r'"\1\2"', code_part)
            code_part = re.sub(r'["\']([^"\']*)["\']\s*\+\s*["\']([^"\']*)["\']', r'"\1\2"', code_part)
            for alias, real in aliases.items():
                code_part = re.sub(rf"\b{alias}\.", real + ".", code_part)
            if "#" in code_part and not code_part.strip().startswith("-----"):
                code_part = code_part.split("#", 1)[0]
            if "//" in code_part:
                code_part = code_part.split("//", 1)[0]
            if not code_part.strip():
                continue

            # TLS as configured: each enabled protocol version and each named cipher suite.
            for hit in tls.hits_in(code_part, path.suffix):
                yield Finding(
                    id="QCI-" + hashlib.sha256(f"{hit.family}|{path.relative_to(root).as_posix()}|{line_no}".encode()).hexdigest()[:12],
                    evidence_path=str(path.relative_to(root)),
                    evidence_line=line_no,
                    evidence_snippet=line.strip()[:200],
                    family=hit.family,
                    quantum_status=hit.status,
                    classical_weak=hit.weak,
                    role=hit.role,
                    source_scanner="qci-pattern",
                    confidence=0.85,
                    parameter_set=hit.param,
                )

            proposal_families = ipsec_families.get(line_no, ())
            for regex, family, status, weak, role in COMPILED:
                if regex.pattern == _TLS_CERT_FIELDS and path.suffix.lower() not in {".yaml", ".yml", ".json"}:
                    continue
                if line_no in node_aes_lines and family == "AES" and regex.pattern.startswith(r"createCipheriv"):
                    continue
                if family not in proposal_families and regex.search(code_part):

                    # One rule: a name inside a string does not count unless that
                    # string is a crypto API argument, or the whole argument.
                    quoted = re.search(r'[\'"`]([^\'"`]*(?:ML-KEM|ML-DSA|PBKDF2|ChaCha20|HMAC|SHA-?1|MD5|DSA|DH|X25519)[^\'"`]*)[\'"`]', code_part, re.I)
                    if quoted:
                        arg = quoted.group(1).strip()
                        api = re.search(r"getInstance\s*\(|generate_\w*\s*\(|hmac\.new\s*\(|hashlib\.\w+|Cipher\.\w+|createCipher\w*\s*\(|createHash\s*\(|createHmac\s*\(|EVP_\w+\s*\(|mlkem\.\w+|Mac\.getInstance|pbkdf2\w*\s*\(|Aes\.Create|RSA\.Create", code_part)
                        bare = re.fullmatch(r"[A-Za-z0-9_+-]{2,40}", arg)
                        if not api and not bare:
                            continue
                    if re.search(r"==\s*['\"]sha1['\"]|==\s*['\"]md5['\"]", code_part, re.I):
                        continue
                    # Drop PQC names in comments and string catalogs; keep calls, assignments, imports, configs.
                    # A name inside a string is not usage, unless the line is a call or an assignment.
                    algorithm_return = re.search(
                        r"\breturn\s+[\"'](?:ML-KEM(?:-(?:512|768|1024))?|ML-DSA(?:-(?:44|65|87))?)[\"']\s*$",
                        code_part,
                        re.I,
                    )
                    # A log line is not a use, unless it also calls a crypto API.
                    if re.search(r"\.(?:warning|info|error|debug|Printf|Println|Print)\s*\(|log\.(?:Printf|Println|Print)\s*\(", code_part):
                        if not re.search(r"hashlib|hmac\.new|getInstance|createHash|EVP_|Cipher\(", code_part):
                            continue
                    if re.search(r"[\"'][^\"']*(?:DSA|DH|HMAC|SHA-?1|PBKDF2|ML-KEM|ML-DSA|SHA3)", code_part, re.I):
                        is_use = re.search(
                            r"getInstance|generate_|hmac\.new|hashlib|Mac\.|pbkdf2|createHash|createHmac|EVP_|mlkem.|KeyEncapsulation\s*\(|Signature\s*\(|[A-Z_]+\s*\(\s*[\"']",
                            code_part,
                            re.I,
                        )
                        expanded_const = code_part != line
                        if not is_use and not algorithm_return and not expanded_const:
                            continue
                    if status in (QuantumStatus.PQC, QuantumStatus.HYBRID):
                        low = code_part.lower().strip()
                        if low.startswith(("#", "//", "/*", "*")):
                            continue
                        if "list.of" in low or low.startswith(('"', "'")):
                            continue
                        # Display strings: char notes[] = {"ML-KEM ..."} or ["ML-KEM-768"]
                        if re.search(r"=\s*[\[{]\s*[\"']", code_part):
                            continue
                        if not algorithm_return and not any(
                            tok in low for tok in ("import", "=", "(", "groups", "kexalgorithms", "ssl_ecdh", "algorithm:", "legacy", "current")
                        ):
                            continue
                        # Prefer the concrete level when the file names one.
                        if family == "ML-KEM":
                            lvl = re.search(r"LEVEL\s*=\s*(512|768|1024)", text)
                            if lvl:
                                family = f"ML-KEM-{lvl.group(1)}"
                        if family == "ML-DSA":
                            lvl = re.search(r"LEVEL\s*=\s*(44|65|87)", text)
                            if lvl:
                                family = f"ML-DSA-{lvl.group(1)}"
                    finding_id += 1
                    snippet = line.strip()[:200]
                    category = ""
                    if family in {"X25519", "DH", "ECDH"} and role == "kex":
                        category = "DH/ECDH"
                    elif family in {"RSA", "ECDSA"} and role == "hostkey":
                        category = "RSA/ECDSA"
                    param = family if role == "hash" else ""
                    if role in ("kem", "kex", "cipher", "protocol") or status == QuantumStatus.HYBRID:
                        param = family
                    if family == "TLS-1.3":
                        param = "TLSv1.3"
                    # Classical parameters from the same line.
                    expanded = code_part
                    for name, val in key_sizes.items():
                        expanded = re.sub(rf"\b{name}\b", val, expanded)
                    m = re.search(r"(?:key_size|KEY_BITS|keyBits|initialize|bit_length)\s*[=(]\s*(\d{3,5})", expanded)
                    if m and family in {"RSA", "DSA", "ECDSA", "DH", "AES"} and "RS256" not in code_part:
                        param = m.group(1)
                    hmac = re.search(r"hmac\.new\([^)]*hashlib\.(sha256|sha1|sha512)|createHmac\(\s*[\"'](sha256|sha1|sha512)|Hmac(SHA256|SHA1|SHA512)", expanded, re.I)
                    if hmac and family == "HMAC":
                        param = (hmac.group(1) or hmac.group(2) or hmac.group(3) or "").upper().replace("SHA", "SHA-")
                    curve_m = re.search(r"SECP(256|384|521)R1|secp(256|384|521)r1|prime256v1", expanded, re.I)
                    if curve_m and family in {"ECDSA", "ECDH", "ECC-P-256", "ECC-P-384"}:
                        param = "P-256" if "256" in curve_m.group(0) else ("P-384" if "384" in curve_m.group(0) else "P-521")
                    curve = re.search(r"SECP(256|384|521)R1|prime256v1|secp256r1|secp384r1", expanded, re.I)
                    if curve and family in {"ECDSA", "ECDH", "ECC-P-256", "ECC-P-384"}:
                        bits = "256" if "256" in curve.group(0).upper() else ("384" if "384" in curve.group(0) else "521")
                        param = f"P-{bits}"
                    if param.upper().startswith("SECP") or param.upper().startswith("PRIME"):
                        if "256" in param:
                            param = "P-256"
                        elif "384" in param:
                            param = "P-384"
                    if family.startswith("AES"):
                        family = "AES"
                        size = ""
                        bits = re.search(r"bit_length\s*=\s*(\d+)", text)
                        init = re.search(r"\.init\s*\(\s*(\d{2,4})\s*\)", text)
                        ur = re.search(r"urandom\s*\(\s*(\d+)", text)
                        default_bits = re.search(r"getInteger\s*\([^,]+,\s*(\d{2,4})\s*\)", text)
                        if bits:
                            size = bits.group(1)
                        elif init:
                            size = init.group(1)
                        elif default_bits:
                            size = default_bits.group(1)
                        elif ur:
                            size = str(int(ur.group(1)) * 8)
                        elif param.isdigit():
                            size = param
                        cipher = re.search(r"\bAES[-_/](128|192|256)[-_/](ECB|GCM|CBC)\b", code_part, re.I)
                        if cipher:
                            size = size or cipher.group(1)
                        mode = ""
                        if re.search(r"modes\.ECB|AES/ECB", code_part):
                            mode = "ECB"
                        elif re.search(r"AESGCM|modes\.GCM|AES/GCM", code_part):
                            mode = "GCM"
                        elif re.search(r"modes\.CBC|AES/CBC", code_part):
                            mode = "CBC"
                        elif cipher:
                            mode = cipher.group(2).upper()
                        param = "-".join(x for x in (size, mode) if x) or param
                    if family in {"3DES", "DES"} and re.search(r"modes\.CBC|CBC", code_part):
                        param = "CBC"
                    if family in {"HMAC", "PBKDF2"} and re.search(r"sha256|SHA256", expanded, re.I):
                        param = "SHA-256"
                    if family == "HMAC" and re.search(r"digestmod\s*=\s*[\"']sha1[\"']|hmac-sha1", expanded, re.I):
                        param = "SHA-1"
                    param = params.refine(family, param or "", lines, index)
                    yield Finding(
                        id="QCI-" + hashlib.sha256(f"{family}|{path.relative_to(root).as_posix()}|{line_no}|{param}".encode()).hexdigest()[:12],
                        evidence_path=str(path.relative_to(root)),
                        evidence_line=line_no,
                        evidence_snippet=snippet,
                        family=family,
                        quantum_status=status,
                        classical_weak=weak,
                        role=role,
                        source_scanner="qci-pattern",
                        confidence=0.85 if status in (QuantumStatus.VULNERABLE, QuantumStatus.PQC) else 0.7,
                        risk_category=category,
                        parameter_set=param,
                    )
        # Additional structured inspection for certificates / keys
        if path.suffix.lower() in {".pem", ".crt", ".cer", ".key", ".der"} or "BEGIN CERTIFICATE" in text or "PRIVATE KEY" in text:
            for extra in inspect_pem(path, root):
                finding_id += 1
                extra.id = f"QCI-{finding_id:04d}"
                yield extra
        if path.suffix.lower() in {".yaml", ".yml"} and "kubernetes.io/tls" in text:
            for extra in inspect_k8s_tls(path, root):
                finding_id += 1
                extra.id = f"QCI-{finding_id:04d}"
                yield extra

    for extra in chain(
        terraform.inspect_kms(root, terraform_files), terraform.inspect_listeners(root, terraform_files),
        yaml_tls.resolve(), resolve_configs(root), resolve_calls_and_maps(root),
        python_wrappers.inspect(python_sources, root),
    ):
        finding_id += 1
        extra.id = f"QCI-{finding_id:04d}"
        yield extra

    # Dependency → crypto capability mapping

    constants = collect_constants(root)
    for path in root.rglob("*"):
        if path.suffix not in {".py", ".java", ".go"}:
            continue
        try:
            text = path.read_text(encoding="utf-8", errors="ignore")
        except Exception:
            continue
        identifiers = set(re.findall(r"\b[A-Za-z_]\w*\b", text))
        for name, value in constants.items():
            if name in identifiers and value in {"AES/GCM", "AES/CBC", "RSA", "SHA-256"}:
                finding_id += 1
                yield Finding(
                    id=f"QCI-{finding_id:04d}",
                    evidence_path=str(path.relative_to(root)),
                    evidence_line=1,
                    evidence_snippet=f"{name} = {value}",
                    family=value.split("/")[0],
                    quantum_status=QuantumStatus.VULNERABLE if value.startswith("RSA") else QuantumStatus.SAFE_SYMMETRIC,
                    role="cipher",
                    source_scanner="qci-crossmod",
                    confidence=0.7,
                    notes="Resolved from a constant in another file.",
                )
                break

    for dep in scan_dependencies(root):
        finding_id += 1
        dep.id = f"QCI-{finding_id:04d}"
        yield dep

    for art in scan_artifacts(root):
        finding_id += 1
        art.id = f"QCI-{finding_id:04d}"
        yield art

    for img in scan_images(root):
        finding_id += 1
        img.id = f"QCI-{finding_id:04d}"
        yield img
