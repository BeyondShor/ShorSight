import hashlib

from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

RSA_BITS = 2048
signing_key = rsa.generate_private_key(public_exponent=65537, key_size=RSA_BITS)
device_key = ec.generate_private_key(ec.SECP384R1())


def encrypt_order(key, nonce, data):
    return AESGCM(key).encrypt(nonce, data, None)


def legacy_card_token(key, block):
    return Cipher(algorithms.AES(key), modes.ECB()).encryptor().update(block)


def cache_key(url):
    return hashlib.md5(url.encode()).hexdigest()


def fingerprint(data):
    return hashlib.sha256(data).hexdigest()
