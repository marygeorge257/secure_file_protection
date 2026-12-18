from Crypto.Cipher import AES
from Crypto.Random import get_random_bytes

from encryption import (
    des_encrypt,
    des_decrypt,
    rsa_encrypt,
    rsa_decrypt
)


def protect_integrity(file_hash, public_key):
    # Step 1: Encrypt SHA-256 hash using DES
    des_key = get_random_bytes(8)

    des_iv, des_result = des_encrypt(file_hash, des_key)

    # Step 2: Encrypt DES result using AES-GCM
    aes_key = get_random_bytes(32)

    aes_cipher = AES.new(aes_key, AES.MODE_GCM)

    aes_result, aes_tag = aes_cipher.encrypt_and_digest(
        des_result
    )

    # Step 3: Combine AES data
    protected_data = (
        aes_cipher.nonce +
        aes_tag +
        aes_result
    )

    # Step 4: Encrypt integrity data using RSA
    encrypted_integrity = rsa_encrypt(
        protected_data,
        public_key
    )

    # Protect the keys using RSA
    encrypted_des_key = rsa_encrypt(des_key, public_key)
    encrypted_aes_key = rsa_encrypt(aes_key, public_key)

    return {
        "encrypted_integrity": encrypted_integrity,
        "encrypted_des_key": encrypted_des_key,
        "des_iv": des_iv,
        "encrypted_aes_key": encrypted_aes_key
    }


def recover_original_hash(integrity_data, private_key):
    # Step 1: RSA decryption
    protected_data = rsa_decrypt(
        integrity_data["encrypted_integrity"],
        private_key
    )

    des_key = rsa_decrypt(
        integrity_data["encrypted_des_key"],
        private_key
    )

    aes_key = rsa_decrypt(
        integrity_data["encrypted_aes_key"],
        private_key
    )

    # Step 2: Extract AES information
    nonce = protected_data[:16]
    tag = protected_data[16:32]
    ciphertext = protected_data[32:]

    # Step 3: AES decryption
    aes_cipher = AES.new(
        aes_key,
        AES.MODE_GCM,
        nonce=nonce
    )

    des_result = aes_cipher.decrypt_and_verify(
        ciphertext,
        tag
    )

    # Step 4: DES decryption
    original_hash = des_decrypt(
        des_result,
        des_key,
        integrity_data["des_iv"]
    )

    return original_hash
