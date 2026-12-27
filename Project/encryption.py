import random


SAMPLE_KEYWORDS = [
    "PLAYFAIR", "MONARCHY", "SECURITY", "NETWORK", "CIPHER",
    "CRYPTOGRAPHY", "ALGORITHM", "ENCRYPTION", "PROTOCOL", "KEYWORD",
    "SECRET", "PROTECT", "DEFENSE", "FIREWALL", "QUANTUM"
]


def generate_random_keyword():
    
    return random.choice(SAMPLE_KEYWORDS)


def create_matrix(keyword):
    clean_key = ""
    for ch in keyword.upper():
        if ch.isalpha():
            clean_key += "I" if ch == "J" else ch

    letters = []
    for ch in clean_key:
        if ch not in letters:
            letters.append(ch)

    kw_set = set(letters)

    for ch in "ABCDEFGHIKLMNOPQRSTUVWXYZ":
        if ch not in letters:
            letters.append(ch)

    matrix = [letters[i:i + 5] for i in range(0, 25, 5)]
    return matrix, kw_set, clean_key


def find_position(matrix, char):
    for r in range(5):
        for c in range(5):
            if matrix[r][c] == char:
                return r, c
    return 0, 0


def prepare_pairs(text):
    clean = ""
    for ch in text.upper():
        if ch.isalpha():
            clean += "I" if ch == "J" else ch

   
    prepared = ""
    i = 0
    while i < len(clean):
        prepared += clean[i]
        if i + 1 < len(clean) and clean[i] == clean[i + 1]:
            prepared += "Q" if clean[i] == "X" else "X"
        i += 1

    if len(prepared) % 2 != 0:
        prepared += "X"

    return [prepared[i:i + 2] for i in range(0, len(prepared), 2)]


def encrypt(plaintext, keyword):
    matrix, _, _ = create_matrix(keyword)
    pairs = prepare_pairs(plaintext)
    steps = []
    cipher_pairs = []

    for pair in pairs:
        c1, c2 = pair[0], pair[1]
        r1, col1 = find_position(matrix, c1)
        r2, col2 = find_position(matrix, c2)
        path = set()

        if r1 == r2:
            out1 = matrix[r1][(col1 + 1) % 5]
            out2 = matrix[r2][(col2 + 1) % 5]
            rule = "SAME ROW (SHIFT RIGHT)"
            for c in range(5):
                path.add((r1, c))
        elif col1 == col2:
            out1 = matrix[(r1 + 1) % 5][col1]
            out2 = matrix[(r2 + 1) % 5][col2]
            rule = "SAME COLUMN (SHIFT DOWN)"
            for r in range(5):
                path.add((r, col1))
        else:
            out1 = matrix[r1][col2]
            out2 = matrix[r2][col1]
            rule = "RECTANGLE (SWAP CORNERS)"
            for r in range(min(r1, r2), max(r1, r2) + 1):
                path.add((r, col1))
                path.add((r, col2))
            for c in range(min(col1, col2), max(col1, col2) + 1):
                path.add((r1, c))
                path.add((r2, c))

        cipher_pairs.append(out1 + out2)
        steps.append({
            "in_pair": pair,
            "out_pair": out1 + out2,
            "in_coords": [(r1, col1), (r2, col2)],
            "out_coords": [find_position(matrix, out1), find_position(matrix, out2)],
            "path_coords": path,
            "rule": rule
        })

    return " ".join(cipher_pairs), steps