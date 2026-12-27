from encryption import create_matrix


def find_position(matrix, ch):
    for r in range(5):
        for c in range(5):
            if matrix[r][c] == ch:
                return r, c
    return None


def prepare_cipher_pairs(ciphertext):
    clean = "".join(ch for ch in ciphertext.upper() if ch.isalpha()).replace("J", "I")
    if len(clean) % 2 != 0:
        clean += "X"
    return [clean[i:i + 2] for i in range(0, len(clean), 2)]


def clean_decrypted_text(raw_text):
    chars = list(raw_text)
    result = []
    i = 0
    while i < len(chars):
        if 0 < i < len(chars) - 1 and chars[i] == "X" and chars[i - 1] == chars[i + 1]:
            i += 1
            continue
        result.append(chars[i])
        i += 1

    if result and result[-1] == "X":
        result.pop()

    return "".join(result)


def decrypt(ciphertext, keyword):
    matrix, _, _ = create_matrix(keyword)
    pairs = prepare_cipher_pairs(ciphertext)
    if not pairs:
        return "", []

    steps = []
    raw_plain_chars = []

    for pair in pairs:
        a, b = pair[0], pair[1]
        r1, c1 = find_position(matrix, a)
        r2, c2 = find_position(matrix, b)

        if r1 == r2:
            out_a = matrix[r1][(c1 - 1) % 5]
            out_b = matrix[r2][(c2 - 1) % 5]
            out_coords = [(r1, (c1 - 1) % 5), (r2, (c2 - 1) % 5)]
            path_coords = [(r1, c) for c in range(5)]
            rule = "SAME ROW (SHIFT LEFT)"
        elif c1 == c2:
            out_a = matrix[(r1 - 1) % 5][c1]
            out_b = matrix[(r2 - 1) % 5][c2]
            out_coords = [((r1 - 1) % 5, c1), ((r2 - 1) % 5, c2)]
            path_coords = [(r, c1) for r in range(5)]
            rule = "SAME COLUMN (SHIFT UP)"
        else:
            out_a = matrix[r1][c2]
            out_b = matrix[r2][c1]
            out_coords = [(r1, c2), (r2, c1)]
            min_r, max_r = min(r1, r2), max(r1, r2)
            min_c, max_c = min(c1, c2), max(c1, c2)
            path_coords = [
                (r, c)
                for r in range(min_r, max_r + 1)
                for c in range(min_c, max_c + 1)
                if (r, c) not in [(r1, c1), (r2, c2), (r1, c2), (r2, c1)]
            ]
            rule = "RECTANGLE (SWAP COLUMNS)"

        out_pair = out_a + out_b
        raw_plain_chars.append(out_pair)
        steps.append({
            "in_pair": pair,
            "out_pair": out_pair,
            "in_coords": [(r1, c1), (r2, c2)],
            "out_coords": out_coords,
            "path_coords": path_coords,
            "rule": rule
        })

    raw_plain = "".join(raw_plain_chars)
    cleaned_plain = clean_decrypted_text(raw_plain)
    return cleaned_plain, steps