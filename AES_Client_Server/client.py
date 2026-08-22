import socket
from Crypto.Cipher import AES
from Crypto.Util.Padding import pad, unpad
from Crypto.Random import get_random_bytes

HOST = "127.0.0.1"
PORT = 5000

# Same AES key as server
KEY = b"1234567890123456"


def encrypt_data(data):
    # Generate random IV
    iv = get_random_bytes(16)

    # Create AES cipher
    cipher = AES.new(KEY, AES.MODE_CBC, iv)

    # Encrypt data
    encrypted = cipher.encrypt(
        pad(data, AES.block_size)
    )

    # Send IV + ciphertext
    return iv + encrypted


def decrypt_data(data):
    # First 16 bytes = IV
    iv = data[:16]

    # Remaining bytes = ciphertext
    ciphertext = data[16:]

    # Create AES cipher
    cipher = AES.new(KEY, AES.MODE_CBC, iv)

    # Decrypt data
    plaintext = unpad(
        cipher.decrypt(ciphertext),
        AES.block_size
    )

    return plaintext


# =====================================================
# CREATE CLIENT
# =====================================================

client = socket.socket(socket.AF_INET, socket.SOCK_STREAM)

client.connect((HOST, PORT))

print("======================================")
print("        CONNECTED TO SERVER")
print("======================================")


# =====================================================
# TASK 1
# SEND 10 KB FILE TO SERVER
# =====================================================

with open("10KB.txt", "rb") as file:
    plaintext = file.read()


print("\n========== 10 KB PLAINTEXT ==========")
print(plaintext.decode("utf-8"))


# Encrypt 10 KB file
ciphertext = encrypt_data(plaintext)


print("\n========== 10 KB CIPHER ==========")
print(ciphertext.hex())


# Send encrypted data
client.sendall(ciphertext)

print("\n10 KB encrypted file sent to server.")


# =====================================================
# TASK 2
# RECEIVE 5 KB FILE FROM SERVER
# =====================================================

data = b""

while True:
    packet = client.recv(4096)

    if not packet:
        break

    data += packet

    if len(packet) < 4096:
        break


print("\n========== RECEIVED 5 KB CIPHER ==========")
print(data.hex())


# Decrypt 5 KB file
plaintext2 = decrypt_data(data)


print("\n========== DECRYPTED 5 KB PLAINTEXT ==========")
print(plaintext2.decode("utf-8"))


# =====================================================
# CLOSE CLIENT
# =====================================================

client.close()

print("\n======================================")
print("           CLIENT CLOSED")
print("======================================")