 AES-128 Encryption Project

 Description
This project is a Python implementation of the AES-128 encryption algorithm.  
It demonstrates how data is encrypted using substitution, permutation, and key expansion techniques.

---

## Features
- AES-128 encryption algorithm
- SubBytes transformation using S-Box
- ShiftRows operation
- MixColumns step
- AddRoundKey process
- Key expansion support

---

 How It Works
AES-128 works on 128-bit blocks and uses 10 rounds of encryption:

1. Initial AddRoundKey
2. 9 Rounds:
   - SubBytes
   - ShiftRows
   - MixColumns
   - AddRoundKey
3. Final Round:
   - SubBytes
   - ShiftRows
   - AddRoundKey

---

##  How to Run

```bash
python aes128.py
