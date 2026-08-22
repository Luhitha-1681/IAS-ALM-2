import socket
from Crypto.Cipher import AES
from Crypto.Util.Padding import pad, unpad
from Crypto.Random import get_random_bytes

HOST = "127.0.0.1"
PORT = 5000

# AES-128 key
KEY = b"1234567890123456"


def encrypt_data(data):
    # Generate a random 16-byte IV
    iv = get_random_bytes(16)

    # Create AES cipher
    cipher = AES.new(KEY, AES.MODE_CBC, iv)

    # Encrypt the data
    encrypted = cipher.encrypt(
        pad(data, AES.block_size)
    )

    # Send IV + ciphertext
    return iv + encrypted


def decrypt_data(data):
    # First 16 bytes are the IV
    iv = data[:16]

    # Remaining bytes are ciphertext
    ciphertext = data[16:]

    # Create AES cipher
    cipher = AES.new(KEY, AES.MODE_CBC, iv)

    # Decrypt
    plaintext = unpad(
        cipher.decrypt(ciphertext),
        AES.block_size
    )

    return plaintext


# =====================================================
# CREATE SERVER
# =====================================================

server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)

server.bind((HOST, PORT))
server.listen(1)

print("======================================")
print("        AES SERVER STARTED")
print("======================================")
print("Waiting for client connection...")

conn, address = server.accept()

print("Client connected:", address)


# =====================================================
# TASK 1
# RECEIVE 10 KB FILE FROM CLIENT
# =====================================================

data = b""

while True:
    packet = conn.recv(4096)

    if not packet:
        break

    data += packet

    if len(packet) < 4096:
        break


print("\n========== RECEIVED 10 KB CIPHER ==========")
print(data.hex())


# Decrypt received data
plaintext = decrypt_data(data)

print("\n========== DECRYPTED 10 KB PLAINTEXT ==========")
print(plaintext.decode("utf-8"))


# =====================================================
# TASK 2
# SEND 5 KB FILE TO CLIENT
# =====================================================

with open("5KB.txt", "rb") as file:
    plaintext2 = file.read()


print("\n========== 5 KB PLAINTEXT ==========")
print(plaintext2.decode("utf-8"))


# Encrypt 5 KB file
ciphertext2 = encrypt_data(plaintext2)


print("\n========== 5 KB CIPHER ==========")
print(ciphertext2.hex())


# Send encrypted 5 KB file
conn.sendall(ciphertext2)

print("\n5 KB encrypted file sent to client.")


# =====================================================
# CLOSE CONNECTION
# =====================================================

conn.close()
server.close()

print("\n======================================")
print("          SERVER CLOSED")
print("======================================")