import asyncio
import os
from bleak import BleakClient
import requests
from Crypto.Cipher import AES
from Crypto.Util.Padding import pad, unpad
from Crypto.Random import get_random_bytes
#Adresse ble de la carte (voir sur la carte directement)
#ADDRESS = "D0:BA:41:F7:8E:3B"
#ADDRESS = "ED:1D:CD:76:EC:32"
ADDRESS = "D4:A4:C7:52:1C:16"
UART_TX = "6e400002-b5a3-f393-e0a9-e50e24dcca9e"  # PC → Thingy
UART_RX = "6e400003-b5a3-f393-e0a9-e50e24dcca9e"  # Thingy → PC
URL = "https://172.16.0.4/projet2/https/php/sensors/ingest.php"
def notification_handler(sender, data):
    decode = data.decode(errors="ignore")
    print(decode.encode())
    splitVal = decode.split("\n\x02")
    bytes_data = splitVal[0].encode('utf-8')
    val = int(bytes_data.hex(), 16)
    print("Valeur :", val, "\n")
    try:
        if val == 1:
            print("Porte ouverte")
            #requests.post(URL, data={
            #    "temperature": None,
            #    "etat": "ouverte"
            #}, timeout=2)
        elif val == 2:
            print("Porte fermée")
            #requests.post(URL, data={
            #     "temperature": None,
            #     "etat": "fermee"
            #}, timeout=2)
        else :
            print("Température : ", val, "°C")
            #requests.post(URL, data={
            #     "temperature": val,
            #     "etat": None
            #}, timeout=2)
    except Exception as e:
        print("Erreur envoi:", e)
    print("\n")

def aes_encrypt(plaintext, key):
    cipher = AES.new(key, AES.MODE_CBC)
    ct_bytes = cipher.encrypt(pad(plaintext.encode(), AES.block_size))
    return cipher.iv + ct_bytes

def aes_decrypt(ciphertext, key):
    iv = ciphertext[:AES.block_size]
    ct = ciphertext[AES.block_size:]
    cipher = AES.new(key, AES.MODE_CBC, iv)
    decrypted = unpad(cipher.decrypt(ct), AES.block_size)
    return decrypted.decode()

async def main():
    async with BleakClient(ADDRESS) as client:
        print("Connecté au Thingy:52")

        #a utiliser plus tard
        key = b'0343BB07C98F8A943E8EB80C0BA3D975'
        
        #Debug
        plain = "test"
        encrypted_text = aes_encrypt(plain, key)
        print("Text chiffré : ", encrypted_text)
        decrypted_text = aes_decrypt(encrypted_text, key)
        print("Text Déchiffré : ", decrypted_text)
        
        await client.start_notify(UART_RX, notification_handler)
        print("Notifications activées, en attente de données...")
        message = str(key)
        await client.write_gatt_char(UART_TX, message.encode())
        await asyncio.sleep(5)
        await client.stop_notify(UART_RX)
asyncio.run(main())
