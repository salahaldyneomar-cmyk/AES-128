
# AES-128 - Full Round Details
# يعرض جميع العمليات لكل round

SBOX = [
    99,124,119,123,242,107,111,197, 48,  1,103, 43,254,215,171,118,
   202,130,201,125,250, 89, 71,240,173,212,162,175,156,164,114,192,
   183,253,147, 38, 54, 63,247,204, 52,165,229,241,113,216, 49, 21,
     4,199, 35,195, 24,150,  5,154,  7, 18,128,226,235, 39,178,117,
     9,131, 44, 26, 27,110, 90,160, 82, 59,214,179, 41,227, 47,132,
    83,209,  0,237, 32,252,177, 91,106,203,190, 57, 74, 76, 88,207,
   208,239,170,251, 67, 77, 51,133, 69,249,  2,127, 80, 60,159,168,
    81,163, 64,143,146,157, 56,245,188,182,218, 33, 16,255,243,210,
   205, 12, 19,236, 95,151, 68, 23,196,167,126, 61,100, 93, 25,115,
    96,129, 79,220, 34, 42,144,136, 70,238,184, 20,222, 94, 11,219,
   224, 50, 58, 10, 73,  6, 36, 92,194,211,172, 98,145,149,228,121,
   231,200, 55,109,141,213, 78,169,108, 86,244,234,101,122,174,  8,
   186,120, 37, 46, 28,166,180,198,232,221,116, 31, 75,189,139,138,
   112, 62,181,102, 72,  3,246, 14, 97, 53, 87,185,134,193, 29,158,
   225,248,152, 17,105,217,142,148,155, 30,135,233,206, 85, 40,223,
   140,161,137, 13,191,230, 66,104, 65,153, 45, 15,176, 84,187, 22
]

RCON = [0x01,0x02,0x04,0x08,0x10,0x20,0x40,0x80,0x1b,0x36]

def gmul(a, b):
    p = 0
    for _ in range(8):
        if b & 1:
            p ^= a
        hi = a & 0x80
        a = (a << 1) & 0xFF
        if hi:
            a ^= 0x1B
        b >>= 1
    return p

def key_expansion(key):
    w = [list(key[i*4:(i+1)*4]) for i in range(4)
    for i in range(4, 44):
        temp = w[i-1][:]
        if i % 4 == 0:
            temp = [temp[1], temp[2], temp[3], temp[0]]
            temp = [SBOX[b] for b in temp]
            temp[0] ^= RCON[i//4 - 1]
        w.append([w[i-4][j] ^ temp[j] for j in range(4)])
    return w

def round_key(w, r):
    return w[r*4][0:4] + w[r*4+1][0:4] + w[r*4+2][0:4] + w[r*4+3][0:4]

def add_round_key(state, rk):
    return [state[i] ^ rk[i] for i in range(16)]

def sub_bytes(state):
    return [SBOX[b] for b in state]

def shift_rows(state):
    m = state[:]
    m[1],m[5],m[9],m[13]  = state[5],state[9],state[13],state[1]
    m[2],m[6],m[10],m[14] = state[10],state[14],state[2],state[6]
    m[3],m[7],m[11],m[15] = state[15],state[3],state[7],state[11]
    return m

def mix_columns(state):
    out = []
    for c in range(4):
        b = state[c*4:(c+1)*4]
        out.append(gmul(2,b[0])^gmul(3,b[1])^b[2]^b[3])
        out.append(b[0]^gmul(2,b[1])^gmul(3,b[2])^b[3])
        out.append(b[0]^b[1]^gmul(2,b[2])^gmul(3,b[3]))
        out.append(gmul(3,b[0])^b[1]^b[2]^gmul(2,b[3]))
    return out

def to_hex(state):
    return ''.join(f'{b:02x}' for b in state)

def aes128_encrypt(plaintext_hex, key_hex):
    plaintext = bytes.fromhex(plaintext_hex)
    key       = bytes.fromhex(key_hex)

    assert len(plaintext) == 16, "Plaintext يجب أن يكون 16 byte (32 hex)"
    assert len(key)       == 16, "Key يجب أن يكون 16 byte (32 hex)"

    w = key_expansion(list(key))

    print("=" * 70)
    print("  AES-128 — كل تفاصيل الـ Rounds")
    print("=" * 70)
    print(f"  PLAINTEXT : {plaintext_hex}")
    print(f"  KEY       : {key_hex}")
    print("=" * 70)

    state = list(plaintext)

    # Round 0
    print(f"\nRound [0]")
    print(f"  input   : {to_hex(state)}")
    rk0 = round_key(w, 0)
    print(f"  k_sch   : {to_hex(rk0)}")
    state = add_round_key(state, rk0)

    # Rounds 1 - 9
    for r in range(1, 10):
        print(f"\nRound [{r}]")
        print(f"  start   : {to_hex(state)}")

        state = sub_bytes(state)
        print(f"  s_box   : {to_hex(state)}")

        state = shift_rows(state)
        print(f"  s_row   : {to_hex(state)}")

        state = mix_columns(state)
        print(f"  m_col   : {to_hex(state)}")

        rk = round_key(w, r)
        print(f"  k_sch   : {to_hex(rk)}")
        state = add_round_key(state, rk)

    # Round 10 (بدون MixColumns)
    print(f"\nRound [10]")
    print(f"  start   : {to_hex(state)}")

    state = sub_bytes(state)
    print(f"  s_box   : {to_hex(state)}")

    state = shift_rows(state)
    print(f"  s_row   : {to_hex(state)}")

    rk10 = round_key(w, 10)
    print(f"  k_sch   : {to_hex(rk10)}")
    state = add_round_key(state, rk10)

    cipher = to_hex(state)
    print(f"\n{'=' * 70}")
    print(f"  CIPHERTEXT : {cipher}")
    print(f"{'=' * 70}\n")

    return cipher


if __name__ == "__main__":
    PT  = "00112233445566778899aabbccddeeff"
    KEY = "000102030405060708090a0b0c0d0e0f"

    aes128_encrypt(PT, KEY)
