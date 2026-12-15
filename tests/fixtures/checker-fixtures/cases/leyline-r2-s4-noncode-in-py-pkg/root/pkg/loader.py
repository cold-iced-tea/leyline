import os
def load(name):
    return open(os.path.join(os.path.dirname(__file__), name)).read()
