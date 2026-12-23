"""
Ed25519 (RFC 8032) em Python puro — SOMENTE biblioteca padrão (`hashlib`, `os`).

Por quê puro: o `KestrelWard.Adversary` é deliberadamente *stdlib-only* (zero dependências
externas obrigatórias — ver `requirements.txt`). Para que o **escopo assinado** possa ser uma
trava OBRIGATÓRIA do agente (fail-closed) — e não uma verificação opcional que some quando a
biblioteca `cryptography` não está instalada — a verificação Ed25519 precisa existir sem
dependências. Esta é a implementação de referência do RFC 8032 (apêndice), validada por
vetores de teste oficiais em `test_ed25519.py`.

Modelo de confiança (assimétrico, a razão de usar Ed25519 em vez do HMAC da Etapa 2):
  - O EMISSOR (líder de segurança) detém a SEMENTE PRIVADA de 32 bytes e assina autorizações
    offline. A semente nunca vive no host do agente.
  - O HOST DO AGENTE possui apenas a CHAVE PÚBLICA de 32 bytes. Com ela ele só consegue
    VERIFICAR autorizações — jamais forjar a própria. (Com HMAC simétrico, quem verifica também
    consegue assinar; aqui não.)

AVISO DE SEGURANÇA: esta implementação de referência NÃO é de tempo constante e não foi
endurecida contra canais laterais. É adequada ao uso aqui — assinar/verificar um punhado de
autorizações de baixa frequência, offline — e NÃO deve ser usada para operações de alto volume
com segredos expostos a um atacante com medição de tempo.
"""

from __future__ import annotations

import hashlib
import os

SEED_BYTES = 32
PUBLIC_KEY_BYTES = 32
SIGNATURE_BYTES = 64

_b = 256
_q = 2 ** 255 - 19
_L = 2 ** 252 + 27742317777372353535851937790883648493


def _sha512(data: bytes) -> bytes:
    return hashlib.sha512(data).digest()


def _expmod(base: int, exp: int, mod: int) -> int:
    return pow(base, exp, mod)


def _inv(x: int) -> int:
    return _expmod(x, _q - 2, _q)


_d = (-121665 * _inv(121666)) % _q
_I = _expmod(2, (_q - 1) // 4, _q)


def _xrecover(y: int) -> int:
    xx = (y * y - 1) * _inv(_d * y * y + 1)
    x = _expmod(xx, (_q + 3) // 8, _q)
    if (x * x - xx) % _q != 0:
        x = (x * _I) % _q
    if x % 2 != 0:
        x = _q - x
    return x


_By = (4 * _inv(5)) % _q
_Bx = _xrecover(_By)
_B = (_Bx % _q, _By % _q)


def _edwards_add(p: tuple[int, int], qp: tuple[int, int]) -> tuple[int, int]:
    x1, y1 = p
    x2, y2 = qp
    denom = _d * x1 * x2 * y1 * y2
    x3 = (x1 * y2 + x2 * y1) * _inv(1 + denom) % _q
    y3 = (y1 * y2 + x1 * x2) * _inv(1 - denom) % _q
    return (x3 % _q, y3 % _q)


def _scalarmult(p: tuple[int, int], e: int) -> tuple[int, int]:
    # Iterativo (double-and-add) para não depender da profundidade de recursão do Python.
    result = (0, 1)  # elemento neutro
    addend = p
    while e > 0:
        if e & 1:
            result = _edwards_add(result, addend)
        addend = _edwards_add(addend, addend)
        e >>= 1
    return result


def _bit(h: bytes, i: int) -> int:
    return (h[i // 8] >> (i % 8)) & 1


def _encodeint(y: int) -> bytes:
    return y.to_bytes(_b // 8, "little")


def _encodepoint(p: tuple[int, int]) -> bytes:
    x, y = p
    bits = [(y >> i) & 1 for i in range(_b - 1)] + [x & 1]
    return bytes(sum(bits[i * 8 + j] << j for j in range(8)) for i in range(_b // 8))


def _decodeint(s: bytes) -> int:
    return int.from_bytes(s, "little")


def _isoncurve(p: tuple[int, int]) -> bool:
    x, y = p
    return (-x * x + y * y - 1 - _d * x * x * y * y) % _q == 0


def _decodepoint(s: bytes) -> tuple[int, int]:
    y = int.from_bytes(s, "little") & ((1 << (_b - 1)) - 1)
    x = _xrecover(y)
    if (x & 1) != _bit(s, _b - 1):
        x = _q - x
    p = (x, y)
    if not _isoncurve(p):
        raise ValueError("ponto decodificado não está na curva")
    return p


def _clamp_scalar(h: bytes) -> int:
    a = 2 ** (_b - 2)
    for i in range(3, _b - 2):
        a += 2 ** i * _bit(h, i)
    return a


def _hint(m: bytes) -> int:
    return _decodeint(_sha512(m)) % (1 << (2 * _b))


def generate_seed() -> bytes:
    """Gera uma semente privada de 32 bytes criptograficamente segura."""
    return os.urandom(SEED_BYTES)


def derive_public_key(seed: bytes) -> bytes:
    """Deriva a chave pública (32 bytes) da semente privada (32 bytes)."""
    if len(seed) != SEED_BYTES:
        raise ValueError(f"semente deve ter {SEED_BYTES} bytes, recebido {len(seed)}")
    h = _sha512(seed)
    a = _clamp_scalar(h)
    return _encodepoint(_scalarmult(_B, a))


def sign(message: bytes, seed: bytes) -> bytes:
    """Assina `message` com a semente privada; retorna assinatura de 64 bytes."""
    if len(seed) != SEED_BYTES:
        raise ValueError(f"semente deve ter {SEED_BYTES} bytes, recebido {len(seed)}")
    h = _sha512(seed)
    a = _clamp_scalar(h)
    public_key = _encodepoint(_scalarmult(_B, a))
    r = _hint(h[SEED_BYTES:2 * SEED_BYTES] + message)
    rr = _scalarmult(_B, r)
    enc_r = _encodepoint(rr)
    s = (r + _hint(enc_r + public_key + message) * a) % _L
    return enc_r + _encodeint(s)


def verify(message: bytes, signature: bytes, public_key: bytes) -> bool:
    """Verifica a assinatura. Retorna False (nunca levanta) para qualquer entrada inválida."""
    try:
        if len(signature) != SIGNATURE_BYTES or len(public_key) != PUBLIC_KEY_BYTES:
            return False
        enc_r = signature[:PUBLIC_KEY_BYTES]
        rr = _decodepoint(enc_r)
        a_point = _decodepoint(public_key)
        s = _decodeint(signature[PUBLIC_KEY_BYTES:])
        if s >= _L:
            # Rejeita S não canônico (maleabilidade de assinatura).
            return False
        h = _hint(enc_r + public_key + message)
        left = _scalarmult(_B, s)
        right = _edwards_add(rr, _scalarmult(a_point, h))
        return left == right
    except (ValueError, IndexError):
        return False
