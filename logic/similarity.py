def damerau_levenshtein_distance(a: str, b: str) -> int:
    """
    Optimal String Alignment (restricted Damerau–Levenshtein) distance.
    Allows transposition of two adjacent characters as a single edit.
    Time/space: O(len(a)*len(b)).
    """
    if a == b:
        return 0
    la, lb = len(a), len(b)
    if la == 0:
        return lb
    if lb == 0:
        return la

    # dp[i][j] = distance between a[:i] and b[:j]
    # Keep only 3 rows to save memory
    prev2 = list(range(lb + 1))  # dp[0]
    prev1 = [0] * (lb + 1)
    curr = [0] * (lb + 1)

    for i in range(1, la + 1):
        curr[0] = i
        ai = a[i - 1]
        for j in range(1, lb + 1):
            bj = b[j - 1]
            cost = 0 if ai == bj else 1
            deletion = prev1[j] + 1
            insertion = curr[j - 1] + 1
            substitution = prev1[j - 1] + cost
            val = deletion if deletion < insertion else insertion
            if substitution < val:
                val = substitution

            # Transposition (adjacent)
            if i > 1 and j > 1 and ai == b[j - 2] and a[i - 2] == bj:
                transposition = prev2[j - 2] + 1
                if transposition < val:
                    val = transposition

            curr[j] = val

        prev2, prev1, curr = prev1, curr, prev2

    # After the final swap, prev1 holds the last computed row
    return prev1[lb]


def similarity_ratio(a: str, b: str) -> float:
    """
    Convert distance to [0,1] similarity using 1 - dist / max_len.
    Empty-vs-empty returns 1.0; empty vs non-empty returns 0.0.
    """
    if a == b:
        return 1.0
    la, lb = len(a), len(b)
    if la == 0 and lb == 0:
        return 1.0
    if la == 0 or lb == 0:
        return 0.0
    d = damerau_levenshtein_distance(a, b)
    m = max(la, lb)
    sim = 1.0 - (d / m)
    if sim < 0.0:
        return 0.0
    if sim > 1.0:
        return 1.0
    return sim


def hamming_distance(a: str, b: str) -> int:
    """
    Extended Hamming distance that allows different lengths by
    counting mismatched positions plus the absolute length difference.
    For equal-length strings, this matches classical Hamming distance.
    """
    if a == b:
        return 0
    la, lb = len(a), len(b)
    n = min(la, lb)
    mismatches = 0
    for i in range(n):
        if a[i] != b[i]:
            mismatches += 1
    return mismatches + abs(la - lb)


def hamming_similarity_ratio(a: str, b: str) -> float:
    """
    1 - (hamming_distance / max_len). Empty-vs-empty => 1.0.
    """
    if a == b:
        return 1.0
    la, lb = len(a), len(b)
    if la == 0 and lb == 0:
        return 1.0
    if la == 0 or lb == 0:
        return 0.0
    d = hamming_distance(a, b)
    m = max(la, lb)
    sim = 1.0 - (d / m)
    if sim < 0.0:
        return 0.0
    if sim > 1.0:
        return 1.0
    return sim


def _lcs_length(a: str, b: str) -> int:
    """Longest Common Subsequence length in O(len(a)*len(b)) time, O(min) space."""
    if not a or not b:
        return 0
    # Ensure b is the shorter to reduce memory
    if len(b) > len(a):
        a, b = b, a
    la, lb = len(a), len(b)
    prev = [0] * (lb + 1)
    curr = [0] * (lb + 1)
    for i in range(1, la + 1):
        ai = a[i - 1]
        for j in range(1, lb + 1):
            if ai == b[j - 1]:
                curr[j] = prev[j - 1] + 1
            else:
                # max of left and up
                v = curr[j - 1]
                if prev[j] > v:
                    v = prev[j]
                curr[j] = v
        prev, curr = curr, prev
    return prev[lb]


def indel_distance(a: str, b: str) -> int:
    """
    Indel distance counts only insertions and deletions (no substitution),
    equal to len(a)+len(b) - 2*LCS(a,b).
    """
    if a == b:
        return 0
    return len(a) + len(b) - 2 * _lcs_length(a, b)


def indel_similarity_ratio(a: str, b: str) -> float:
    """1 - indel_distance / max_len; empty/empty => 1.0."""
    if a == b:
        return 1.0
    la, lb = len(a), len(b)
    if la == 0 and lb == 0:
        return 1.0
    if la == 0 or lb == 0:
        return 0.0
    d = indel_distance(a, b)
    m = max(la, lb)
    sim = 1.0 - (d / m)
    if sim < 0.0:
        return 0.0
    if sim > 1.0:
        return 1.0
    return sim


def jaro_similarity(a: str, b: str) -> float:
    """
    Jaro similarity in [0,1]. 1.0 for exact match, 0.0 if no matches.
    Reference: https://en.wikipedia.org/wiki/Jaro%E2%80%93Winkler_distance
    """
    if a == b:
        return 1.0
    la, lb = len(a), len(b)
    if la == 0 or lb == 0:
        return 0.0

    match_dist = max(0, max(la, lb) // 2 - 1)
    a_matches = [False] * la
    b_matches = [False] * lb

    matches = 0
    for i in range(la):
        start = max(0, i - match_dist)
        end = min(i + match_dist + 1, lb)
        for j in range(start, end):
            if b_matches[j]:
                continue
            if a[i] != b[j]:
                continue
            a_matches[i] = True
            b_matches[j] = True
            matches += 1
            break

    if matches == 0:
        return 0.0

    # Count transpositions
    a_m = []
    b_m = []
    for i in range(la):
        if a_matches[i]:
            a_m.append(a[i])
    for j in range(lb):
        if b_matches[j]:
            b_m.append(b[j])
    transpositions = sum(1 for x, y in zip(a_m, b_m) if x != y) // 2

    m = matches
    jaro = (m / la + m / lb + (m - transpositions) / m) / 3.0
    # clamp
    if jaro < 0.0:
        return 0.0
    if jaro > 1.0:
        return 1.0
    return jaro


def jaro_winkler_similarity(a: str, b: str, p: float = 0.1, max_prefix: int = 4) -> float:
    """
    Jaro–Winkler similarity. Boosts Jaro by common prefix length (up to 4) * p.
    Returns value in [0,1].
    """
    j = jaro_similarity(a, b)
    if j == 0.0:
        return 0.0
    # common prefix length up to max_prefix
    l = 0
    for x, y in zip(a, b):
        if x == y:
            l += 1
            if l >= max_prefix:
                break
        else:
            break
    jw = j + l * p * (1.0 - j)
    if jw < 0.0:
        return 0.0
    if jw > 1.0:
        return 1.0
    return jw


def levenshtein_distance(a: str, b: str) -> int:
    """
    Classic Levenshtein edit distance (insert/delete/substitute, no transposition).
    O(len(a)*len(b)) time, O(min) space.
    """
    if a == b:
        return 0
    la, lb = len(a), len(b)
    if la == 0:
        return lb
    if lb == 0:
        return la
    # Ensure b is shorter to reduce memory
    if lb > la:
        a, b = b, a
        la, lb = lb, la
    prev = list(range(lb + 1))
    curr = [0] * (lb + 1)
    for i in range(1, la + 1):
        curr[0] = i
        ai = a[i - 1]
        for j in range(1, lb + 1):
            cost = 0 if ai == b[j - 1] else 1
            deletion = prev[j] + 1
            insertion = curr[j - 1] + 1
            substitution = prev[j - 1] + cost
            # curr[j] = min(deletion, insertion, substitution)
            m = deletion if deletion < insertion else insertion
            curr[j] = substitution if substitution < m else m
        prev, curr = curr, prev
    return prev[lb]


def levenshtein_similarity_ratio(a: str, b: str) -> float:
    """
    1 - levenshtein_distance / max_len; empty/empty => 1.0.
    """
    if a == b:
        return 1.0
    la, lb = len(a), len(b)
    if la == 0 and lb == 0:
        return 1.0
    if la == 0 or lb == 0:
        return 0.0
    d = levenshtein_distance(a, b)
    m = max(la, lb)
    sim = 1.0 - (d / m)
    if sim < 0.0:
        return 0.0
    if sim > 1.0:
        return 1.0
    return sim


# --- OSA (Optimal String Alignment) ---
def osa_distance(a: str, b: str) -> int:
    """
    OSA distance is the restricted Damerau–Levenshtein distance
    (adjacent transposition counted once, each substring edited at most once).
    This implementation reuses the same algorithm as damerau_levenshtein_distance.
    """
    return damerau_levenshtein_distance(a, b)


def osa_similarity_ratio(a: str, b: str) -> float:
    if a == b:
        return 1.0
    la, lb = len(a), len(b)
    if la == 0 and lb == 0:
        return 1.0
    if la == 0 or lb == 0:
        return 0.0
    d = osa_distance(a, b)
    m = max(la, lb)
    sim = 1.0 - (d / m)
    if sim < 0.0:
        return 0.0
    if sim > 1.0:
        return 1.0
    return sim


# --- Prefix (Longest Common Prefix) ---
def _lcp_length(a: str, b: str) -> int:
    n = min(len(a), len(b))
    i = 0
    while i < n and a[i] == b[i]:
        i += 1
    return i


def prefix_distance(a: str, b: str) -> int:
    """
    Prefix distance based on longest common prefix (LCP).
    Here we define distance = max(len(a), len(b)) - LCP(a,b).
    """
    if a == b:
        return 0
    lcp = _lcp_length(a, b)
    return max(len(a), len(b)) - lcp


def prefix_similarity_ratio(a: str, b: str) -> float:
    """
    Similarity = LCP(a,b) / max_len, empty/empty => 1.0, empty vs non-empty => 0.0.
    """
    if a == b:
        return 1.0
    la, lb = len(a), len(b)
    if la == 0 and lb == 0:
        return 1.0
    if la == 0 or lb == 0:
        return 0.0
    lcp = _lcp_length(a, b)
    m = max(la, lb)
    sim = lcp / m
    if sim < 0.0:
        return 0.0
    if sim > 1.0:
        return 1.0
    return sim


# --- Postfix (Longest Common Suffix) ---
def _lcsuf_length(a: str, b: str) -> int:
    na, nb = len(a), len(b)
    i = 0
    while i < na and i < nb and a[na - 1 - i] == b[nb - 1 - i]:
        i += 1
    return i


def postfix_distance(a: str, b: str) -> int:
    """
    Postfix distance based on longest common suffix (LCSuf).
    distance = max(len(a), len(b)) - LCSuf(a,b).
    """
    if a == b:
        return 0
    lcsuf = _lcsuf_length(a, b)
    return max(len(a), len(b)) - lcsuf


def postfix_similarity_ratio(a: str, b: str) -> float:
    """
    Similarity = LCSuf(a,b) / max_len, empty/empty => 1.0, empty vs non-empty => 0.0.
    """
    if a == b:
        return 1.0
    la, lb = len(a), len(b)
    if la == 0 and lb == 0:
        return 1.0
    if la == 0 or lb == 0:
        return 0.0
    lcsuf = _lcsuf_length(a, b)
    m = max(la, lb)
    sim = lcsuf / m
    if sim < 0.0:
        return 0.0
    if sim > 1.0:
        return 1.0
    return sim
