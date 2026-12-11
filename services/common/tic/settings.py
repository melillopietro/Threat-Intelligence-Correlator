import os


def env(name: str, default=None, required: bool = False):
    v = os.environ.get(name, default)
    if required and (v is None or v == ""):
        raise RuntimeError(f"Variabile d'ambiente obbligatoria mancante: {name}")
    return v


def env_bool(name: str, default: bool = False) -> bool:
    return str(env(name, str(default))).strip().lower() in ("1", "true", "yes", "on")
