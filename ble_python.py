import asyncio
import os
from bleak import BleakClient
from Crypto.Cipher import AES
#Adresse ble de la carte (voir sur la carte directement)
ADDRESS = "D0:BA:41:F7:8E:3B"
#ADDRESS = "ED:1D:CD:76:EC:32"
#ADDRESS = "D4:A4:C7:52:1C:16"
UART_TX = "6e400002-b5a3-f393-e0a9-e50e24dcca9e"  # PC → Thingy
UART_RX = "6e400003-b5a3-f393-e0a9-e50e24dcca9e"  # Thingy → PC
#0 = IV    1 = Text
flag_chiffrement  = 0
mode_test = True
afficher = False
iv = ""
enc_data = ""
def notification_handler(sender, data):
    val = ""
    decode = data.hex()
    print(decode)
    global flag_chiffrement, iv, enc_data, mode_test, afficher
    if flag_chiffrement == 0:
        iv = decode
        print("iv : ", iv)
    else:
        enc_data = decode
        print("Données chiffrées : ", enc_data)
    if flag_chiffrement == 1:
        val = aes_cbc_decrypt(enc_data, iv).decode(errors='ignore')
        print("Text déchiffré : ", val)
        afficher = True
    if mode_test == False and afficher == True:
        val = val.split('\x00')
        if val[0] == "1" and val[1] == "":
            print("Porte ouverte")
        elif val[0] == "2" and val[1] == "":
            print("Porte fermée")
        else :
            arr = list(val[0])
            print("Température : ", arr[0]+arr[1]+","+arr[2]+arr[3]+"°C")
    if flag_chiffrement == 1:
        if mode_test == True :
            mode_test = False
        flag_chiffrement = -1
    flag_chiffrement += 1
    afficher = False
    print("\n")

def aes_cbc_decrypt(ciphertext_hex, iv_hex):
    key_hex = '102233445566778899AABBCCDDEEFF00'
    key = bytes.fromhex(key_hex)
    iv = bytes.fromhex(iv_hex)
    ciphertext = bytes.fromhex(ciphertext_hex)
    cipher = AES.new(key, AES.MODE_CBC, iv)
    plaintext = cipher.decrypt(ciphertext)

    return plaintext

async def main():
    async with BleakClient(ADDRESS) as client:
        print("Connecté au Thingy:52")
        await client.start_notify(UART_RX, notification_handler)
        print("Notifications activées, en attente de données...")
        message = "test message"
        await client.write_gatt_char(UART_TX, message.encode())
        await asyncio.sleep(5)
        await client.stop_notify(UART_RX)
asyncio.run(main())
