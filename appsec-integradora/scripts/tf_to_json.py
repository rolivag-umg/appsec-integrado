#!/usr/bin/env python3
"""Convierte archivos Terraform (.tf) a un JSON normalizado para evaluarlo con OPA.

Salida:  {"resources": [{"type": "...", "name": "...", "config": {...}}]}
No requiere `terraform` ni credenciales: solo analiza el texto de la configuración.

Uso:  python scripts/tf_to_json.py infra/insecure > /tmp/input.json
"""
import json
import pathlib
import sys

import hcl2


def normalize(value):
    """Quita las comillas/interpolaciones que algunas versiones de python-hcl2 dejan en cadenas."""
    if isinstance(value, str):
        v = value.strip()
        if v.startswith('"') and v.endswith('"'):
            v = v[1:-1]
        return v
    if isinstance(value, list):
        return [normalize(v) for v in value]
    if isinstance(value, dict):
        return {k: normalize(v) for k, v in value.items()}
    return value


def main(path: str) -> None:
    resources = []
    for tf in sorted(pathlib.Path(path).glob("*.tf")):
        with open(tf, encoding="utf-8") as fh:
            parsed = hcl2.load(fh)
        for block in parsed.get("resource", []):
            for rtype, instances in block.items():
                rtype = normalize(rtype)
                for name, config in instances.items():
                    resources.append({"type": rtype, "name": normalize(name), "config": normalize(config)})
    json.dump({"resources": resources}, sys.stdout, indent=2)


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit("uso: tf_to_json.py <directorio con .tf>")
    main(sys.argv[1])
