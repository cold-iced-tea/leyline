import os, runpy
def load(name):
    return runpy.run_path(os.path.join("data", name))
