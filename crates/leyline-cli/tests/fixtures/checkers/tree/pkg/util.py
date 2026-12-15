def normalize(key):
    cleaned = key.strip()
    return cleaned.lower()


def total(values):
    out = 0
    for v in values:
        out += v
    return out
