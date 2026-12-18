import hashlib
def generate_hash(file_data):
    hash_value = hashlib.sha256(file_data).digest()
    return hash_value
