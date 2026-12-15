from pkg.store import save, load
from pkg.util import normalize


def handler(req):
    key = normalize(req.key)
    return save(key, req.body)


def fetch(req):
    return load(normalize(req.key))
