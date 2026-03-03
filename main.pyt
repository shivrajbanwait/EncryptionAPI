from fastapi import FastAPI, HTTPException
# fastapi handles the webserver HTTP exceeption allows to send error codes 
from pydantic import BaseModel
# Ensures the data sent to the API is teh correct type 
import base64
# base 64 library converts raw binary data into text so it can be passed through the internet 
import os
# Allows us to talk to the OS to get random numbers 
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
# This handles the encryotion 
app = FastAPI() 

Master_KEY = AESGCM.generate_key(bit_length = 256)
# Generating Secret Key using 32 bytes 
key = os.random(32)

class EncryptRequest(BaseModel):
    plaintext: str # User sends the plaintext {plaintext: "text"}

class DecryptRequest(BaseModel):
    ciphertext: str # The text that was scrambled 
    nonce: str # This number is required to unlock the scramble 

@app.post("/encrypt")
async def encrypt_endpoint(data: EncryptRequest):

    # Initializing AES engine with the secret key 
    aesgcm = AESGCM(Master_KEY)

    #Generating 12 byte nonce
    nonce = os.urandom(12)

    ct_bytes = aesgcm.encrypt(nonce, data.plaintext.encode(), None)

    return {
        "nonce": base64.b64encode(nonce).decode('utf-8'),
        "ciphertext": base64.b64encode(ct_bytes).decode('utf-8')
    
    }
# Handles decrypt URL
@app.post("/decrypt")
async def decrypt_endpoint(data: DecryptRequest):
    try:
        aesgcm = AESGCM(Master_KEY)
        # Convert the Base64 text back into raw binary bytes 
        nonce = base64.b64decode(data.nonce)
        ciphertext = base64.b64decode(data.ciphertext)
        # Decrypt the bytes back into the original message 
        decrypted_bytes = aesgcm.decrypt(nonce, ciphertext, None)

        return{
            #Converting the bytes back into strings that can be displayed and read 
            "plaintext": decrypted_bytes.decode('utf-8')
        }
    except Exception:
        # If the key is wrong or tampoered with it will raise this exception
        raise HTTPException(status_code=400, detail="Decryption Failed")