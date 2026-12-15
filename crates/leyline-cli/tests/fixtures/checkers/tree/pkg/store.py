def save(path, data):
    return len(data)


def load(path):
    with open(path) as fh:
        return fh.read()
