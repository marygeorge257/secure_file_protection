import os

from Crypto.Cipher import AES, DES, PKCS1_OAEP
from Crypto.PublicKey import RSA
from Crypto.Random import get_random_bytes
from Crypto.Util.Padding import pad, unpad
from Crypto.Hash import SHA256


def generate_rsa_keys():
    os.makedirs("keys", exist_ok=True)

    key = RSA.generate(2048)

    with open("keys/private.pem", "wb") as file:
        file.write(key.export_key())

    with open("keys/public.pem", "wb") as file:
        file.write(key.publickey().export_key())


def load_public_key():
    with open("keys/public.pem", "rb") as file:
        return RSA.import_key(file.read())


def load_private_key():
    with open("keys/private.pem", "rb") as file:
        return RSA.import_key(file.read())


def aes_encrypt(data, key):
    cipher = AES.new(key, AES.MODE_GCM)
    ciphertext, tag = cipher.encrypt_and_digest(data)
    return cipher.nonce, ciphertext, tag


def aes_decrypt(ciphertext, key, nonce, tag):
    cipher = AES.new(key, AES.MODE_GCM, nonce=nonce)
    return cipher.decrypt_and_verify(ciphertext, tag)


def rsa_encrypt(data, public_key):
    cipher = PKCS1_OAEP.new(public_key, hashAlgo=SHA256)
    return cipher.encrypt(data)
def rsa_decrypt(data, private_key):
    cipher = PKCS1_OAEP.new(private_key, hashAlgo=SHA256)
    return cipher.decrypt(data)
def des_encrypt(data, key):
    iv = get_random_bytes(8)
    cipher = DES.new(key, DES.MODE_CBC, iv)
    encrypted_data = cipher.encrypt(pad(data, DES.block_size))
    return iv, encrypted_data
def des_decrypt(data, key, iv):
    cipher = DES.new(key, DES.MODE_CBC, iv)
    decrypted_data = cipher.decrypt(data)
    return unpad(decrypted_data, DES.block_size)
