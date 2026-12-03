"""Protocol JSON and statement helpers with ECMAScript wire semantics.

``canonical`` mirrors the server's binary64 numbers, including rounding unsafe
integers. Use ``canonical_strict`` to refuse numbers outside the portable signed
domain. The legacy client helpers remain available from ``valun.client``.
"""

import hashlib
import json
import math
import re

from .client import (CANONICAL_STRICT_DEPTH, MAX_SAFE_INTEGER, NETWORK, TESTNET,
                     ValunError, canonical_strict, js_safe_int)


def _text(s):
    # JSON.stringify escapes lone UTF-16 halves, while leaving other Unicode
    # characters (including U+2028/U+2029) intact.
    return re.sub(r'[\ud800-\udfff]', lambda m: f'\\u{ord(m[0]):04x}', json.dumps(s, ensure_ascii=False))


def _number(v):
    try:
        n = float(v)
    except OverflowError:
        n = math.inf
    if not math.isfinite(n):
        raise ValunError('bad_terms', 'unsupported value in terms: a non-finite number')
    if n == 0:
        return '0'
    # Python and ECMAScript use shortest round-trip binary64 digits. Their
    # decimal/scientific thresholds and exponent padding differ.
    text = repr(n).lower()
    mantissa, _, exponent = text.partition('e')
    exponent = int(exponent or 0)
    sign = '-' if mantissa.startswith('-') else ''
    mantissa = mantissa.lstrip('-')
    whole, _, fraction = mantissa.partition('.')
    digits = (whole + fraction).lstrip('0')
    point = len(whole) + exponent
    if whole == '0':
        point -= len(whole + fraction) - len(digits)
    digits = digits.rstrip('0')
    if 0 < point <= 21:
        return sign + (digits + '0' * max(0, point - len(digits)) if point >= len(digits)
                       else digits[:point] + '.' + digits[point:])
    if -6 < point <= 0:
        return sign + '0.' + '0' * (-point) + digits
    exp = point - 1
    return sign + digits[0] + ('.' + digits[1:] if len(digits) > 1 else '') + f'e{exp:+d}'


def canonical(v):
    """Canonical JSON: UTF-16 key order, JSON.stringify strings and numbers."""
    if v is None:
        return 'null'
    if isinstance(v, bool):
        return 'true' if v else 'false'
    if isinstance(v, (int, float)):
        return _number(v)
    if isinstance(v, str):
        return _text(v)
    if isinstance(v, list):
        return '[' + ','.join(canonical(x) for x in v) + ']'
    if isinstance(v, dict):
        if not all(isinstance(k, str) for k in v):
            raise ValunError('bad_terms', 'unsupported value in terms: an object key that is not text')
        keys = sorted(v, key=lambda k: k.encode('utf-16-be', 'surrogatepass'))
        return '{' + ','.join(_text(k) + ':' + canonical(v[k]) for k in keys) + '}'
    raise ValunError('bad_terms', f'unsupported value in terms: {type(v).__name__}')


def terms_hash(terms):
    return hashlib.sha256(canonical(terms).encode('utf-8')).hexdigest()


def statement(kind, *parts):
    if not isinstance(kind, str) or not all(isinstance(p, str) for p in parts):
        raise TypeError('statement kind and parts are text')
    return '\n'.join([f'valun-pilot/{kind}/1', *parts])


def surety_problems(terms, network, unit):
    """The same shape checks and problem order as JavaScript suretyProblems."""
    def count(v):
        n = js_safe_int(v)
        return n is not None and n >= 0

    def shaped(o, *keys):
        return isinstance(o, dict) and set(o) == set(keys)

    def text(pattern, v):
        return isinstance(v, str) and re.fullmatch(pattern, v) is not None

    terms = terms if isinstance(terms, dict) else {}
    problems = []
    level, ref = terms.get('backing_level'), terms.get('collateral_ref')
    if level not in ('promise_only', 'shared_reserve'):
        problems.append("backing_level must be 'promise_only' or 'shared_reserve' (dedicated_box is not supported)")
    elif level == 'promise_only':
        if ref is not None or 'collateral_ref' not in terms:
            problems.append('collateral_ref must be null for promise_only')
    elif network != TESTNET or not (
            shaped(ref, 'chain', 'box_id', 'contract_hash', 'verified_amount', 'verified_height', 'encumbrance_mode')
            and ref['chain'] == 'ergo-testnet' and text(r'[0-9a-f]{64}', ref['box_id'])
            and text(r'[0-9a-f]{64}', ref['contract_hash']) and count(ref['verified_amount'])
            and count(ref['verified_height']) and ref['verified_height'] > 0 and ref['encumbrance_mode'] == 'shared'):
        problems.append('shared_reserve needs collateral_ref {chain: ergo-testnet, box_id, contract_hash (64 hex), '
                        'verified_amount (nanoERG), verified_height, encumbrance_mode: shared} on the testnet')
    fee = terms.get('surety_fee')
    f = fee.get('bps_or_flat') if isinstance(fee, dict) else None
    priced = ((shaped(f, 'type', 'value') and f['type'] == 'bps' and count(f['value']) and f['value'] <= 10000)
              or (shaped(f, 'type', 'amount', 'unit') and f['type'] == 'flat' and count(f['amount']) and f['unit'] == unit))
    if not (shaped(fee, 'bps_or_flat', 'payer', 'paid_deal_id') and priced and text(r'vp_[0-9a-f]{12}', fee['payer'])
            and (fee['paid_deal_id'] is None or text(r'vd_[0-9a-f]{16}', fee['paid_deal_id']))):
        problems.append(f'surety_fee must be {{bps_or_flat: {{type: bps, value: 0 to 10000}} or {{type: flat, amount, unit: {unit}}}, '
                        'payer (a participant id), paid_deal_id (null or a deal id)}')
    return problems
