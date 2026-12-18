
import os
import json
import base64
import zipfile
import hashlib
from file_handler import read_file, save_file
from hashing import generate_hash
from Crypto.Random import get_random_bytes

from encryption import (
    generate_rsa_keys,
    load_public_key,
    load_private_key,
    aes_encrypt,
    aes_decrypt,
    rsa_encrypt,
    rsa_decrypt
)

from integrity import (
    protect_integrity,
    recover_original_hash
)

def encode_data(data):
    return base64.b64encode(data).decode("utf-8")


def decode_data(data):
    return base64.b64decode(data)

def encrypt_file():

    file_path = input("Enter file path: ")

    if not os.path.isfile(file_path):
        print("File not found!")
        return

    allowed_extensions = [".txt", ".docx", ".pptx"]

    extension = os.path.splitext(file_path)[1].lower()

    if extension not in allowed_extensions:
        print("Unsupported file type!")
        return

    # Read original file
    original_data = read_file(file_path)

    # Generate SHA-256
    original_hash = generate_hash(original_data)

    # Load RSA public key
    public_key = load_public_key()

    # AES file encryption
    file_aes_key = get_random_bytes(32)

    nonce, ciphertext, tag = aes_encrypt(
        original_data,
        file_aes_key
    )

    # Protect AES file key using RSA
    encrypted_file_key = rsa_encrypt(
        file_aes_key,
        public_key
    )

    # Protect file integrity
    integrity_data = protect_integrity(
        original_hash,
        public_key
    )

    # Prepare metadata
    metadata = {
        "filename": os.path.basename(file_path),
        "file_nonce": encode_data(nonce),
        "file_tag": encode_data(tag),
        "encrypted_file_key": encode_data(encrypted_file_key),

        "encrypted_integrity": encode_data(
            integrity_data["encrypted_integrity"]
        ),

        "encrypted_des_key": encode_data(
            integrity_data["encrypted_des_key"]
        ),

        "des_iv": encode_data(
            integrity_data["des_iv"]
        ),

        "encrypted_aes_key": encode_data(
            integrity_data["encrypted_aes_key"]
        )
    }

    os.makedirs("output", exist_ok=True)

    output_name = os.path.basename(file_path) + ".sfp"

    output_path = os.path.join("output", output_name)

    # Save protected package
    with zipfile.ZipFile(output_path, "w") as package:

        package.writestr(
            "encrypted_file.bin",
            ciphertext
        )

        package.writestr(
            "metadata.json",
            json.dumps(metadata, indent=4)
        )

    print("File encrypted successfully!")
    print("Saved to:", output_path)

def decrypt_file():

    package_path = input("Enter encrypted file path: ")

    if not os.path.isfile(package_path):
        print("File not found!")
        return

    private_key = load_private_key()

    try:
        # Read encrypted package
        with zipfile.ZipFile(package_path, "r") as package:

            ciphertext = package.read("encrypted_file.bin")

            metadata = json.loads(
                package.read("metadata.json").decode("utf-8")
            )

        # Decode metadata
        nonce = decode_data(metadata["file_nonce"])
        tag = decode_data(metadata["file_tag"])

        encrypted_file_key = decode_data(
            metadata["encrypted_file_key"]
        )

        # Recover AES file key
        file_aes_key = rsa_decrypt(
            encrypted_file_key,
            private_key
        )

        # Decrypt original file
        original_data = aes_decrypt(
            ciphertext,
            file_aes_key,
            nonce,
            tag
        )

        # Recover protected integrity information
        integrity_data = {
            "encrypted_integrity": decode_data(
                metadata["encrypted_integrity"]
            ),

            "encrypted_des_key": decode_data(
                metadata["encrypted_des_key"]
            ),

            "des_iv": decode_data(
                metadata["des_iv"]
            ),

            "encrypted_aes_key": decode_data(
                metadata["encrypted_aes_key"]
            )
        }

        original_hash = recover_original_hash(
            integrity_data,
            private_key
        )

        # Calculate hash of recovered file
        recovered_hash = generate_hash(original_data)

        # Save recovered file
        os.makedirs("output", exist_ok=True)

        output_path = os.path.join(
            "output",
            "recovered_" + metadata["filename"]
        )

        save_file(output_path, original_data)

        print("File decrypted successfully!")
        print("Recovered file:", output_path)

        # Integrity verification
        if recovered_hash == original_hash:

            print("Integrity Verification: PASSED")
            print("The file is authentic.")

        else:

            print("Integrity Verification: FAILED")
            print("The file integrity could not be verified.")

    except Exception as error:

        print("Decryption failed!")
        print("Error:", error)

def main():

    os.makedirs("keys", exist_ok=True)
    os.makedirs("output", exist_ok=True)

    if not (
        os.path.exists("keys/public.pem")
        and os.path.exists("keys/private.pem")
    ):
        print("Generating RSA Keys...")
        generate_rsa_keys()

    while True:

        print("\n===== SECURE FILE PROTECTION =====")

        print("1. Encrypt File")
        print("2. Decrypt File")
        print("3. Exit")

        choice = input("Choose an option: ")

        if choice == "1":

            encrypt_file()

        elif choice == "2":

            decrypt_file()

        elif choice == "3":

            print("Goodbye!")
            break

        else:

            print("Invalid choice!")


if __name__ == "__main__":
    main()

