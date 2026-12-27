import random
import math
from collections import Counter
from encryption import SAMPLE_KEYWORDS, create_matrix

ENGLISH_LETTER_FREQ = {
    "A": 8.167, "B": 1.492, "C": 2.782, "D": 4.253, "E": 12.702,
    "F": 2.228, "G": 2.015, "H": 6.094, "I": 6.996, "J": 0.153,
    "K": 0.772, "L": 4.025, "M": 2.406, "N": 6.749, "O": 7.507,
    "P": 1.929, "Q": 0.095, "R": 5.987, "S": 6.327, "T": 9.056,
    "U": 2.758, "V": 0.978, "W": 2.360, "X": 0.150, "Y": 1.974,
    "Z": 0.074
}

COMMON_ENGLISH_DIGRAPHS = {
    "TH": 3.56, "HE": 3.07, "IN": 2.43, "ER": 2.05, "AN": 1.99,
    "RE": 1.85, "ON": 1.76, "AT": 1.49, "EN": 1.45, "ND": 1.35,
    "TI": 1.34, "ES": 1.34, "OR": 1.28, "TE": 1.20, "OF": 1.17,
    "ED": 1.17, "IS": 1.13, "IT": 1.12, "AL": 1.09, "AR": 1.07,
    "ST": 1.05, "TO": 1.04, "NT": 1.04, "NG": 0.95, "SE": 0.93
}

COMMON_WORDS = [
    "THE", "AND", "ING", "TION", "THAT", "WITH", "FOR", "ARE",
    "THIS", "FROM", "HAVE", "NOT", "CIPHER", "KEY", "TEXT", "WAS"
]


def clean_cipher_pairs(ciphertext):
    clean = "".join(ch for ch in ciphertext.upper() if ch.isalpha()).replace("J", "I")
    if len(clean) % 2 != 0:
        clean = clean[:-1]
    return [clean[i:i + 2] for i in range(0, len(clean), 2)]


def analyze_digraph_frequency(ciphertext):
    pairs = clean_cipher_pairs(ciphertext)
    total_pairs = len(pairs)
    if total_pairs == 0:
        return 0, [], []

    counts = Counter(pairs)
    top_cipher = [(p, c, (c / total_pairs) * 100) for p, c in counts.most_common(6)]
    english_top = list(COMMON_ENGLISH_DIGRAPHS.items())[:6]
    return total_pairs, top_cipher, english_top


def fast_decrypt(pairs, key_list):
    pos = {ch: idx for idx, ch in enumerate(key_list)}
    result = []

    for p in pairs:
        r1, c1 = divmod(pos[p[0]], 5)
        r2, c2 = divmod(pos[p[1]], 5)

        if r1 == r2:
            result.append(key_list[r1 * 5 + (c1 - 1) % 5])
            result.append(key_list[r2 * 5 + (c2 - 1) % 5])
        elif c1 == c2:
            result.append(key_list[((r1 - 1) % 5) * 5 + c1])
            result.append(key_list[((r2 - 1) % 5) * 5 + c2])
        else:
            result.append(key_list[r1 * 5 + c2])
            result.append(key_list[r2 * 5 + c1])

    return "".join(result)


def score_text(text):
    score = 0.0
    if not text:
        return score

    for ch in text:
        score += ENGLISH_LETTER_FREQ.get(ch, 0.0) * 0.5

    for i in range(len(text) - 1):
        pair = text[i:i + 2]
        if pair in COMMON_ENGLISH_DIGRAPHS:
            score += COMMON_ENGLISH_DIGRAPHS[pair] * 2.5

    for word in COMMON_WORDS:
        if word in text:
            score += len(word) * 5.0

    score -= text.count("X") * 0.5
    return score


def recover_key_heuristic(ciphertext, iterations=5000, restarts=3):
    pairs = clean_cipher_pairs(ciphertext)
    if not pairs:
        return None, "", 0.0, "No valid ciphertext."

    best_dict_key = None
    best_dict_score = -99999.0
    best_dict_plain = ""

    for kw in SAMPLE_KEYWORDS:
        mat, _, _ = create_matrix(kw)
        flat_key = [ch for row in mat for ch in row]
        plain = fast_decrypt(pairs, flat_key)
        sc = score_text(plain)
        if sc > best_dict_score:
            best_dict_score = sc
            best_dict_key = flat_key
            best_dict_plain = plain

    word_hits = sum(1 for w in COMMON_WORDS if w in best_dict_plain)
    if word_hits >= 2:
        recovered_matrix = [best_dict_key[i:i + 5] for i in range(0, 25, 5)]
        status = f"Key recovered via Dictionary Heuristic. Score: {best_dict_score:.1f}"
        return recovered_matrix, best_dict_plain, best_dict_score, status

    best_key = None
    best_score = -99999.0
    best_plain = ""

    for _ in range(restarts):
        current_key = list("ABCDEFGHIKLMNOPQRSTUVWXYZ")
        random.shuffle(current_key)
        current_plain = fast_decrypt(pairs, current_key)
        current_score = score_text(current_plain)

        for step in range(iterations):
            temp = max(0.1, 10.0 * (1.0 - step / iterations))
            candidate = current_key[:]

            move = random.random()
            if move < 0.85:
                a, b = random.sample(range(25), 2)
                candidate[a], candidate[b] = candidate[b], candidate[a]
            elif move < 0.92:
                r1, r2 = random.sample(range(5), 2)
                for c in range(5):
                    candidate[r1 * 5 + c], candidate[r2 * 5 + c] = candidate[r2 * 5 + c], candidate[r1 * 5 + c]
            else:
                c1, c2 = random.sample(range(5), 2)
                for r in range(5):
                    candidate[r * 5 + c1], candidate[r * 5 + c2] = candidate[r * 5 + c2], candidate[r * 5 + c1]

            cand_plain = fast_decrypt(pairs, candidate)
            cand_score = score_text(cand_plain)
            diff = cand_score - current_score

            if diff > 0 or random.random() < math.exp(diff / temp):
                current_key = candidate
                current_score = cand_score
                if current_score > best_score:
                    best_score = current_score
                    best_key = current_key[:]
                    best_plain = cand_plain

    recovered_matrix = [best_key[i:i + 5] for i in range(0, 25, 5)]

    if len(pairs) < 30:
        status = "Note: Text is short (<60 chars). Accuracy is low; try a longer paragraph."
    else:
        status = f"Heuristic search finished ({iterations * restarts} steps). Best Score: {best_score:.1f}"

    return recovered_matrix, best_plain, best_score, status