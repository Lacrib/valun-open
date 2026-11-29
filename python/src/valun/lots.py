"""Lot sales: one participant, several recipient keys (fix inbox #217). A preview, off by default: `valun config lot_sales
on` turns it on in a profile, and the Valun server must offer it too (its operator's PILOT_LOTS=on and a tracker that
serves held transfers; otherwise its lot routes do not exist and every step here says so).

A lot sale sells part of a note a seller B holds from an issuer A to a buyer D, for a Lightning payment, so that a
stalled sale locks only the part sold, never B's other notes from A nor D's other claims:

  quote      B offers D AMOUNT of A's note for PRICE sat (an ordinary deal: B pays, D is paid, terms name A as the
             payment issuer and carry the line `valun-lot/1 price_sat=PRICE`, which both sign)
  accept / decline   D answers the quote; accepting also binds D's buyer lot key and tells B it is ready to pay
  sell       B, step by step: binds its seller lot key, splits the amount sold from its registered key onto it (A signs
             too), pays the deal from it to D's lot key, and asks for the tracker's payment hash for the sale
  invoice    B attaches its hold invoice for that payment hash (made on its own node) to the held sale
  buy        D checks the held sale and the invoice (the payment hash, the price), signs, and is told to pay the invoice
  release    B, once its node shows D's payment accepted: the tracker answers the preimage, which B's node settles with
  complete   D (or anyone with the preimage) completes the sale; A's debt to D's lot key is then D's claim
  tasks      A: the splits and held sales waiting for its signature (also run by `valun clearing run`)
  list       every lot of this profile: the issuer, the owner, who paid whom, the amount owned, what can be collected
             now and the issuer's reserve capacity as reported (unverified)

A lot key is SHA-256("basis/lot-key/1" || lot secret || deal id || 0x00 || role) mod n: this profile's own, never
sent anywhere, derived again whenever it is needed. Its binding to the deal (binding_text, signed by the registered key
and by the lot key) is kept by Valun with the deal; the profile keeps its lot records in state['lots'], and when they are
lost (a profile copied before the sale, say) `list` recovers them from the deal list, checking each binding against the
keys this profile derives and its registered keys. When an agent key rotates, the profile preserves its original
lot_secret_hex (and prior_secrets_hex) so open lots and recovery from the deal list survive key rotation.

Every message is rebuilt here from the terms before it is signed (R1): the server's copy must be byte for byte the one
these terms give, or nothing is signed.
"""
import hashlib
import os
import re
import time

from . import basis as vb
from . import novation as nv
from .client import ValunError, amount_text, sha256_hex, statement

LOT_KEY_TAG = b'basis/lot-key/1'
ROLES = ('seller', 'buyer')
QUOTE_TAG = 'valun-lot/1'
_PRICE_RE = re.compile(r'(?:^|\s)valun-lot/1 price_sat=(\d{1,12})(?:\s|$|[.,;)])')
STATE_FLAG = 'lot_sales'           # the profile's switch (`valun config lot_sales on`)
STATE_KEY = 'lots'                 # the profile's lot records: {deal_id: record}
DEFAULT_DEADLINE_HOURS = 24


# ---------------------------------------------------------------- keys and messages
def lot_secret(secret_hex, deal_id, role) -> bytes:
    """The lot key's secret for this profile's secret, deal and role (32 bytes)."""
    if role not in ROLES:
        raise ValunError('bad_arguments', f'a lot role is seller or buyer, not {role!r}')
    if not (isinstance(secret_hex, str) and secret_hex):
        raise ValunError('not_connected', 'this profile has no signing key')
    h = hashlib.sha256(LOT_KEY_TAG + bytes.fromhex(secret_hex) + deal_id.encode('utf-8') + b'\x00' + role.encode('ascii')).digest()
    k = int.from_bytes(h, 'big') % vb.N
    if k == 0:
        raise ValunError('lot_key_zero', 'this deal and role give no lot key')
    return k.to_bytes(32, 'big')


def lot_pubkey(secret_hex, deal_id, role) -> str:
    return vb.public_key(lot_secret(secret_hex, deal_id, role)).hex()


def lot_sign(secret_hex, deal_id, role, msg: bytes) -> str:
    s = lot_secret(secret_hex, deal_id, role)
    return vb.sign(msg, s, vb.public_key(s)).hex()


def binding_text(deal_id, role, pubkey) -> str:
    """What the registered key and the lot key both sign to bind the lot key to the deal and the role (as UTF-8)."""
    return f'valun/lot-key/1\n{deal_id}\n{role}\n{pubkey}'


def _u64(n):
    return int(n).to_bytes(8, 'big')


def held_condition_message(issuer, from_key, to_key, amount, timestamp, from_before, to_before, payment_hash, deadline_ms,
                           nft, denomination) -> bytes:
    """basis/held-transfer/1 (205 bytes): the transfer from_key -> to_key of `amount` of issuer's debt at `timestamp`,
    from the source edge's state from_before {total, timestamp} and the destination's to_before (None: a new edge), held
    until the preimage of payment_hash is shown or the deadline (ms) passes."""
    A = bytes.fromhex(issuer)
    fb, tb = from_before, to_before
    m = (b'basis/held-transfer/1' + vb.debt_key(A, bytes.fromhex(from_key), denomination) + vb.debt_key(A, bytes.fromhex(to_key), denomination)
         + _u64(amount) + _u64(timestamp) + _u64(fb['total']) + _u64(fb['timestamp'])
         + _u64(tb['total'] if tb else 0) + _u64(tb['timestamp'] if tb else 0)
         + bytes.fromhex(payment_hash) + _u64(deadline_ms) + bytes.fromhex(nft))
    if len(m) != 205:
        raise ValunError('bad_template', 'the held condition is not 205 bytes')
    return m


def decision_message(hold_id, nft, release=True) -> bytes:
    """basis/held-decision/1: the payer's release (or refusal) of a held transfer. A tracker with TR-23f takes only the
    sealed release (sealed_release_message) for a release; this message remains for the buyer's abort."""
    return b'basis/held-decision/1' + bytes.fromhex(hold_id) + bytes([1 if release else 0]) + bytes.fromhex(nft)


# ---------------------------------------------------------------- TR-23f: the release sealed to the seller's release key
# The tracker answers a seller's release with the preimage sealed to an X25519 release key that only this profile can
# derive, for one exact sale: RFC 9180 HPKE, base mode, one suite (SEAL_SUITE), through pyca/cryptography (the optional
# `valun[lots]` extra, pinned to cryptography 50.0.2). Valun relays the sealed box only; this client opens it, checks it
# against the payment hash, and hands the preimage straight to the seller's own node (or a new 0600 file). The preimage
# is never printed, never on a command line, and never kept in the profile.
SEALED_RELEASE_TAG = b'basis/held-decision/2'
SEAL_INFO_TAG = b'basis/held-seal/1'
SEAL_SUITE = 'DHKEM(X25519, HKDF-SHA256), HKDF-SHA256, ChaCha20Poly1305'
RELEASE_KEY_SALT = b'valun/lot-release-key/1'
LOTS_EXTRA = 'pip install "valun[lots]"'


def sale_ref(deal_id, terms_hash) -> bytes:
    """The exact signed sale a sealed release names: SHA-256 of `valun/lot-sale/1\\n{deal id}\\n{agreed terms hash}`
    (Valun's lot section shows the same, `sale_ref`)."""
    return hashlib.sha256(f'valun/lot-sale/1\n{deal_id}\n{terms_hash}'.encode('utf-8')).digest()


def sealed_release_message(hold_id, release_pubkey, sale_ref_, nft) -> bytes:
    """basis/held-decision/2 || holdId || 0x01 || releaseKey || saleRef || trackerNftId (150 bytes): what the seller's
    lot key signs to have its release sealed to release_pubkey for that sale."""
    m = SEALED_RELEASE_TAG + bytes.fromhex(hold_id) + b'\x01' + bytes.fromhex(release_pubkey) + sale_ref_ + bytes.fromhex(nft)
    if len(m) != 150:
        raise ValunError('bad_template', 'the sealed release message is not 150 bytes')
    return m


def seal_info(hold_id, payment_hash, nft, from_recipient, release_pubkey, sale_ref_) -> bytes:
    """The HPKE info a sealed release is bound by: basis/held-seal/1 || holdId || paymentHash || trackerNftId ||
    fromRecipient (the seller lot key, 33 bytes) || releaseKey || saleRef (210 bytes)."""
    m = (SEAL_INFO_TAG + bytes.fromhex(hold_id) + bytes.fromhex(payment_hash) + bytes.fromhex(nft) + bytes.fromhex(from_recipient)
         + bytes.fromhex(release_pubkey) + sale_ref_)
    if len(m) != 210:
        raise ValunError('bad_template', 'the seal info is not 210 bytes')
    return m


def _pyca():
    try:
        from cryptography.exceptions import InvalidTag
        from cryptography.hazmat.primitives import hashes, hpke, serialization
        from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
        from cryptography.hazmat.primitives.kdf.hkdf import HKDF
    except ImportError:
        raise ValunError('lots_extra_missing', f"a seller's sealed release needs pyca/cryptography: {LOTS_EXTRA}") from None
    return {'InvalidTag': InvalidTag, 'hashes': hashes, 'hpke': hpke, 'serialization': serialization, 'X25519PrivateKey': X25519PrivateKey,
            'HKDF': HKDF}


def release_key(secret_hex, deal_id, terms_hash, hold_id):
    """The seller's X25519 release key for one exact sale: HKDF-SHA256 (pyca/cryptography) of its seller lot secret, salt
    `valun/lot-release-key/1`, info = deal id || 0x00 || agreed terms hash || 0x00 || hold id. Another deal, agreement or
    hold gives another key. Derived again whenever needed, never stored. Returns (private key, public key hex)."""
    p = _pyca()
    info = deal_id.encode('utf-8') + b'\x00' + terms_hash.encode('ascii') + b'\x00' + bytes.fromhex(hold_id)
    raw = p['HKDF'](algorithm=p['hashes'].SHA256(), length=32, salt=RELEASE_KEY_SALT, info=info).derive(lot_secret(secret_hex, deal_id, 'seller'))
    sk = p['X25519PrivateKey'].from_private_bytes(raw)
    pk = sk.public_key().public_bytes(p['serialization'].Encoding.Raw, p['serialization'].PublicFormat.Raw).hex()
    return sk, pk


def open_sealed_release(private_key, box, info) -> bytes:
    """The 32-byte preimage in a sealed release box ({enc, ct} hex), opened with pyca/cryptography's HPKE under `info`.
    bad_sealed_release when it does not open for this key and info."""
    p = _pyca()
    suite = p['hpke'].Suite(p['hpke'].KEM.X25519, p['hpke'].KDF.HKDF_SHA256, p['hpke'].AEAD.CHACHA20_POLY1305)
    try:
        pre = suite.decrypt(bytes.fromhex(box['enc'] + box['ct']), private_key, info)
    except (p['InvalidTag'], ValueError, KeyError, TypeError):
        raise ValunError('bad_sealed_release', 'the sealed release does not open for your release key and this sale') from None
    if len(pre) != 32:
        raise ValunError('bad_sealed_release', 'the sealed release does not hold a 32-byte preimage')
    return pre


class LndRest:
    """A party's own LND node over its REST API: TLS checked against the node's own certificate (its tls.cert), and a
    macaroon file (the invoice macaroon settles; the read-only one reads a payment). The preimage goes to the node in a
    request body only. Errors name the request, never a secret."""

    def __init__(self, url, macaroon_path, tlscert_path):
        import ssl
        if not (isinstance(url, str) and url.startswith('https://')):
            raise ValunError('bad_arguments', "--lnd-rest: the https URL of your node's REST API")
        self.url = url.rstrip('/')
        with open(macaroon_path, 'rb') as f:
            self._macaroon = f.read().hex()
        self._tls = ssl.create_default_context(cafile=tlscert_path)

    def call(self, method, path, body=None):
        import json as _json
        import urllib.error
        import urllib.request
        req = urllib.request.Request(self.url + path, method=method, data=None if body is None else _json.dumps(body).encode(),
                                     headers={'Grpc-Metadata-macaroon': self._macaroon, 'Content-Type': 'application/json'})
        where = f"{method} {path.split('?')[0]}"
        try:
            with urllib.request.urlopen(req, context=self._tls, timeout=20) as r:
                return _json.load(r)
        except urllib.error.HTTPError as e:
            raise ValunError('lnd_refused', f'your node refused {where}: HTTP {e.code}') from None
        except (urllib.error.URLError, OSError) as e:
            raise ValunError('lnd_unreachable', f'your node did not answer {where}: {type(e).__name__}') from None

    def invoice_state(self, payment_hash):
        """OPEN, ACCEPTED (the buyer's payment is held), SETTLED or CANCELED."""
        return (self.call('GET', f'/v1/invoice/{payment_hash}') or {}).get('state')

    def settle(self, preimage: bytes):
        import base64
        self.call('POST', '/v2/invoices/settle', {'preimage': base64.b64encode(preimage).decode('ascii')})

    def payment_preimage(self, payment_hash) -> bytes:
        """The preimage of this node's succeeded payment for payment_hash."""
        r = self.call('GET', '/v1/payments?include_incomplete=true&max_payments=1000&reversed=true') or {}
        for x in r.get('payments') or []:
            if x.get('payment_hash') == payment_hash and x.get('status') == 'SUCCEEDED' and re.fullmatch(r'[0-9a-f]{64}', x.get('payment_preimage') or ''):
                return bytes.fromhex(x['payment_preimage'])
        raise ValunError('not_paid', 'your node shows no succeeded payment for this payment hash')


# ---------------------------------------------------------------- BOLT11, as far as a buyer needs to check one
_B32 = 'qpzry9x8gf2tvdw0s3jn54khce6mua7l'
_HRP_RE = re.compile(r'ln(bcrt|bc|tbs|tb|sb)(\d+)?([munp])?')
_MSAT_PER = {'m': 100_000_000, 'u': 100_000, 'n': 100, None: 100_000_000_000}


def _polymod(values):
    g = (0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3)
    chk = 1
    for v in values:
        b = chk >> 25
        chk = (chk & 0x1ffffff) << 5 ^ v
        for i in range(5):
            chk ^= g[i] if (b >> i) & 1 else 0
    return chk


def _bytes_of(words):
    acc, bits, out = 0, 0, bytearray()
    for w in words:
        acc, bits = (acc << 5) | w, bits + 5
        while bits >= 8:
            bits -= 8
            out.append((acc >> bits) & 0xff)
    return bytes(out)


def _int_of(words):
    n = 0
    for w in words:
        n = n * 32 + w
    return n


def bolt11(invoice):
    """What a BOLT11 invoice says that a buyer checks: its network prefix, amount (msat, and sat when whole), payment
    hash, payee node (when the invoice names it), creation time and expiry. The checksum is checked; the node's signature
    is not (a buyer's own node checks it when it pays). bad_invoice for anything else."""
    s = invoice.strip().lower() if isinstance(invoice, str) else ''
    pos = s.rfind('1')
    if not s.startswith('ln') or pos < 4 or len(s) - pos < 8 + 104 + 6:
        raise ValunError('bad_invoice', 'not a BOLT11 invoice')
    hrp, data = s[:pos], s[pos + 1:]
    if any(ch not in _B32 for ch in data):
        raise ValunError('bad_invoice', 'not a BOLT11 invoice (characters)')
    words = [_B32.index(ch) for ch in data]
    if _polymod([ord(x) >> 5 for x in hrp] + [0] + [ord(x) & 31 for x in hrp] + words) != 1:
        raise ValunError('bad_invoice', 'the invoice checksum does not match')
    m = _HRP_RE.fullmatch(hrp)
    if not m:
        raise ValunError('bad_invoice', f'unknown invoice prefix {hrp!r}')
    msat = None
    if m.group(2):
        n, unit = int(m.group(2)), m.group(3)
        if unit == 'p':
            if n % 10:
                raise ValunError('bad_invoice', 'the invoice amount is not a whole millisatoshi')
            msat = n // 10
        else:
            msat = n * _MSAT_PER[unit]
    words = words[:-6]
    out = {'network': m.group(1), 'amount_msat': msat, 'amount_sat': msat // 1000 if msat is not None and msat % 1000 == 0 else None,
           'timestamp': _int_of(words[:7]), 'payment_hash': None, 'payee_node': None, 'expiry_s': 3600}
    i, end = 7, len(words) - 104
    while i + 3 <= end:
        t, ln = words[i], words[i + 1] * 32 + words[i + 2]
        d = words[i + 3:i + 3 + ln]
        i += 3 + ln
        if t == 1 and ln == 52:
            out['payment_hash'] = _bytes_of(d)[:32].hex()
        elif t == 19 and ln == 53:
            out['payee_node'] = _bytes_of(d)[:33].hex()
        elif t == 6:
            out['expiry_s'] = _int_of(d)
    if not out['payment_hash']:
        raise ValunError('bad_invoice', 'the invoice names no payment hash')
    return out


# ---------------------------------------------------------------- terms
def terms_of(d):
    """The agreed terms of a deal view (else its current offer's): the dict that names the payer and the payee."""
    if isinstance(d, dict):
        if isinstance(d.get('payer'), dict) and isinstance(d.get('payee'), dict) and 'price' in d:
            return d
        for k in ('agreement', 'current', 'terms'):
            t = terms_of(d.get(k))
            if t:
                return t
    return None


def price_sat_of(terms):
    """The Lightning price a lot quote's signed terms carry (`valun-lot/1 price_sat=N`), or None."""
    for k in ('description', 'deliverable'):
        v = ((terms or {}).get('service') or {}).get(k) or (terms or {}).get(k)
        m = _PRICE_RE.search(v) if isinstance(v, str) else None
        if m:
            return int(m.group(1))
    return None


def quote_text(seller, buyer, issuer, amount, unit, price_sat):
    """A lot quote's title, description and deliverable."""
    amt = amount_text(amount, unit)
    title = f"Lot sale: {amt} of {issuer}'s note for {price_sat} sat over Lightning"
    description = (f"{QUOTE_TAG} price_sat={price_sat}. {seller} sells {buyer} {amt} of {issuer}'s note, paid by transfer "
                   f"onto a lot key of {buyer}'s. {buyer} pays {price_sat} sat over Lightning to {seller}'s hold invoice, which "
                   f"comes with the held sale; {buyer} pays only once the tracker holds the sale, and the sale completes only "
                   f"with that invoice's preimage.")
    deliverable = f"{buyer}'s word that it is ready to pay {price_sat} sat over Lightning ({QUOTE_TAG})"
    return title, description, deliverable


# ---------------------------------------------------------------- the profile's records
def enabled(state):
    return bool((state or {}).get(STATE_FLAG))


def records(state):
    v = (state or {}).get(STATE_KEY)
    return v if isinstance(v, dict) else {}


def remember(c, deal_id, **kv):
    def fn(state):
        lots = state.get(STATE_KEY) if isinstance(state.get(STATE_KEY), dict) else {}
        lots.setdefault(deal_id, {}).update(kv, updated_at=int(time.time() * 1000))
        state[STATE_KEY] = lots
    c.store.update(fn)


_SECRET_HEX_RE = re.compile(r'^[0-9a-fA-F]{64}$')


def _valid_secret_hex(v):
    return isinstance(v, str) and bool(_SECRET_HEX_RE.fullmatch(v))


def store_lot_secrets(store) -> list:
    """Candidate lot derivation secrets for `store`, in priority order: [lot_secret_hex, current_secret_hex, *prior_secrets_hex]."""
    state = getattr(store, 'state', None)
    state = state if isinstance(state, dict) else {}
    lot_sec = store.lot_secret() if callable(getattr(store, 'lot_secret', None)) else state.get('lot_secret_hex')
    cur_sec = store.secret() if callable(getattr(store, 'secret', None)) else state.get('secret')
    priors = store.prior_secrets() if callable(getattr(store, 'prior_secrets', None)) else state.get('prior_secrets_hex')
    out = []
    for cand in [lot_sec, cur_sec] + (list(priors) if isinstance(priors, (list, tuple)) else []):
        if _valid_secret_hex(cand) and cand.lower() not in out:
            out.append(cand.lower())
    return out


def primary_lot_secret(store):
    """The secret new lots derive from: lot_secret_hex when pinned across rotations, else the current profile secret."""
    cands = store_lot_secrets(store)
    return cands[0] if cands else (store.secret() if callable(getattr(store, 'secret', None)) else None)


def resolve_lot_secret(store, deal_id, role, expected_pubkey=None):
    """The secret in `store` that derives `expected_pubkey` (when given), else primary_lot_secret(store)."""
    cands = store_lot_secrets(store)
    if expected_pubkey is None:
        return primary_lot_secret(store)
    for s in cands:
        if lot_pubkey(s, deal_id, role) == expected_pubkey:
            return s
    raise ValunError('bad_template', 'the lot record names another key than this profile derives; nothing was signed')


def store_registered_keys(c) -> list:
    """This profile's current and prior registered public keys, for checking its own bindings across key rotations."""
    out = []
    cur = getattr(c, 'pubkey', None)
    if isinstance(cur, str) and cur:
        out.append(cur)
    for s in store_lot_secrets(getattr(c, 'store', None)):
        pk = vb.public_key(bytes.fromhex(s)).hex()
        if pk not in out:
            out.append(pk)
    return out


def verify_binding(c, deal_id, role, b, registered_key=None):
    """None when binding b (a deal view's lot.bindings[role]) binds this profile's own lot key for the deal and role: a
    key this profile's lot secrets derive, signed by its registered key (current or prior, or registered_key: another
    participant's, for an issuer checking the parties) and by that lot key. Otherwise why not."""
    if not isinstance(b, dict) or not isinstance(b.get('pubkey'), str):
        return 'no binding'
    pk = b['pubkey']
    if registered_key is None:
        cands = store_lot_secrets(c.store)
        if not cands:
            raise ValunError('not_connected', 'this profile has no signing key')
        if not any(lot_pubkey(s, deal_id, role) == pk for s in cands):
            return "the bound key is not the one this profile derives for this deal and role"
        reg_keys = store_registered_keys(c)
    else:
        reg_keys = [registered_key]
    text = binding_text(deal_id, role, pk)
    if b.get('text') not in (None, text):
        return 'the binding is not over the text this deal, role and key give'
    try:
        sig_bytes = bytes.fromhex(b.get('signature') or '')
        if not any(vb.verify(sig_bytes, text.encode('utf-8'), bytes.fromhex(rk)) for rk in reg_keys):
            return 'the binding is not signed by the registered key'
        if not vb.verify(bytes.fromhex(b.get('lot_signature') or ''), text.encode('utf-8'), bytes.fromhex(pk)):
            return 'the binding is not signed by the lot key'
    except ValueError:
        return 'the binding signatures are not hex'
    return None


def _hold_ids(lot):
    h = (lot or {}).get('hold') or {}
    return {k: h.get(k) for k in ('transfer_id', 'hold_id', 'payment_hash', 'deadline_ms') if h.get(k) is not None}


def recover(c, deals=None):
    """The lots of this profile found in its Valun deal list (each deal view's lot section): {deal_id: record} for each
    binding verify_binding accepts, and [{deal_id, role, why}] for those it refuses (never recorded)."""
    me = c.store.state.get('participant_id')
    found, refused = {}, []
    for d in deals if deals is not None else (c.deals() or []):
        lot = d.get('lot') if isinstance(d, dict) else None
        t = terms_of(d)
        if not isinstance(lot, dict) or not t:
            continue
        role = 'seller' if t['payer'].get('id') == me else 'buyer' if t['payee'].get('id') == me else None
        b = (lot.get('bindings') or {}).get(role) if role else None
        if not b:
            continue
        why = verify_binding(c, d['id'] if 'id' in d else t.get('deal_id'), role, b)
        did = d.get('id') or t.get('deal_id')
        if why:
            refused.append({'deal_id': did, 'role': role, 'why': why})
            continue
        iss = lot.get('issuer') or {}
        found[did] = {'role': role, 'lot_pubkey': b['pubkey'], 'issuer_id': iss.get('id'), 'issuer_pubkey': iss.get('pubkey'),
                      'amount': (t.get('price') or {}).get('amount'), 'price_sat': price_sat_of(t),
                      'counterparty': (t['payee'] if role == 'seller' else t['payer']).get('id'), 'source': 'recovered from the deal list',
                      **_hold_ids(lot)}
    return found, refused


# ---------------------------------------------------------------- the steps
def _net(c):
    info = c.info()
    nft, denom = info.get('tracker_nft_id'), info.get('denomination')
    if not (isinstance(nft, str) and len(nft) == 64 and isinstance(denom, str)):
        raise ValunError('bad_response', 'GET /info names no tracker and unit')
    return {'nft': nft, 'denomination': denom}


def _M(A, R, total, ts, n):
    return vb.note_message(bytes.fromhex(A), bytes.fromhex(R), int(total), int(ts), bytes.fromhex(n['nft']), n['denomination'])


def _PA(A, R, prior_total, prior_ts, ts, n):
    return vb.prior_ack_message(bytes.fromhex(A), bytes.fromhex(R), int(prior_total), int(prior_ts), int(ts), bytes.fromhex(n['nft']),
                                n['denomination'])


def lot_payment_messages(issuer, seller_key, buyer_key, amount, timestamp, from_before, to_before, nft, denomination):
    """The two note slots of a lot payment (<A>><Bs>:new and <A>><Ds>:new): a lot payment takes the held path from its
    first signature and never signs an ordinary <A>><Bs>:prior acknowledgment."""
    n = {'nft': nft, 'denomination': denomination}
    fe, te = f'{issuer}>{seller_key}', f'{issuer}>{buyer_key}'
    return {f'{fe}:new': _M(issuer, seller_key, from_before['total'] - amount, timestamp, n),
            f'{te}:new': _M(issuer, buyer_key, (to_before['total'] if to_before else 0) + amount, timestamp, n)}


def _lots_route(c, method, path, body=None):
    try:
        return c.request(method, path, body)
    except ValunError as e:
        if e.status == 404 and e.code == 'not_found' and str(e).strip().lower() == 'not found':      # the answer of an unknown route
            raise ValunError('lots_unavailable', 'this Valun server does not offer lot sales (its operator has not turned them on, '
                                                 'or its tracker serves no held transfers)') from None
        raise


class LotSales:
    """The lot steps of this profile's client (see the module's text). c: a connected valun.client.Client."""

    def __init__(self, c):
        self.c = c

    # -- reading
    @property
    def me(self):
        return self.c.store.state.get('participant_id')

    def _secret(self, deal_id=None, role=None, expected_pubkey=None):
        if deal_id is not None and role is not None:
            return resolve_lot_secret(self.c.store, deal_id, role, expected_pubkey)
        return primary_lot_secret(self.c.store)

    def deal(self, deal_id):
        return self.c.deal(deal_id)

    def lot_view(self, deal_id):
        return _lots_route(self.c, 'GET', f'/pilot/v1/deals/{deal_id}/lot')

    def _role(self, d):
        t = terms_of(d)
        if not t:
            raise ValunError('not_a_lot', 'this deal has no terms yet')
        if t['payer'].get('id') == self.me:
            return 'seller', t
        if t['payee'].get('id') == self.me:
            return 'buyer', t
        raise ValunError('not_your_deal', 'you are not a party to this deal')

    def _lot_terms(self, d):
        role, t = self._role(d)
        iss = t.get('payment_issuer')
        price = price_sat_of(t)
        if not isinstance(iss, dict) or price is None:
            raise ValunError('not_a_lot', f'this deal is not a lot quote: its terms name no payment issuer or carry no "{QUOTE_TAG} price_sat=N" line')
        return role, t, iss, price

    def _check_issuer(self, lv, issuer_id):
        """The lot view's issuer, checked against this client's own read of the issuer's registered key."""
        iss = (lv or {}).get('issuer') or {}
        pk = self.c._registered_key(issuer_id)
        if iss.get('id') not in (None, issuer_id) or iss.get('pubkey') not in (None, pk):
            raise ValunError('bad_template', "the lot view's issuer is not the deal's payment issuer under its registered key")
        return pk

    def _bind(self, deal_id, role, issuer_id):
        sec = self._secret(deal_id, role)
        pk = lot_pubkey(sec, deal_id, role)
        text = binding_text(deal_id, role, pk)
        _lots_route(self.c, 'POST', f'/pilot/v1/deals/{deal_id}/lot-key',
                    {'role': role, 'pubkey': pk, 'signature': self.c._sign(text), 'lot_signature': lot_sign(sec, deal_id, role, text.encode('utf-8'))})
        remember(self.c, deal_id, role=role, lot_pubkey=pk, issuer_id=issuer_id, bound_at=int(time.time() * 1000), source='profile')
        return pk

    # -- the seller
    def quote(self, buyer, issuer, amount, price_sat, deliver_by_hours=48, offer_ttl_hours=24):
        if not (isinstance(amount, int) and amount > 0 and isinstance(price_sat, int) and price_sat > 0):
            raise ValunError('bad_arguments', 'the amount and the price are whole numbers above 0')
        b, a = self.c.resolve_participant(buyer), self.c.resolve_participant(issuer)
        mine = self.c.me()
        title, desc, deliverable = quote_text(mine.get('handle') or self.me, b.get('handle') or b['id'], a.get('handle') or a['id'], amount,
                                              self.c.unit, price_sat)
        r = self.c.propose(b['id'], 'payer', title, desc, deliverable, amount, deliver_by_hours, offer_ttl_hours, pay_with=a['id'])
        did = (r or {}).get('id') or (r or {}).get('deal_id')
        remember(self.c, did, role='seller', issuer_id=a['id'], amount=amount, price_sat=price_sat, counterparty=b['id'], state='quoted',
                 source='profile')
        return {'deal_id': did, 'status': (r or {}).get('status'), 'say': [
            f"Quoted {b.get('handle') or b['id']} {amount_text(amount, self.c.unit)} of {a.get('handle') or a['id']}'s note for {price_sat} sat "
            f"(deal {did}). When it accepts, `valun lots sell {did}` takes the sale on step by step."]}

    def _split(self, deal_id, d, lv, issuer_pk, n):
        """Start the split if it is not, check its messages, and sign this seller's five slots if they are not."""
        sp = lv.get('split')
        if not sp or sp.get('state') == 'failed':
            lv = _lots_route(self.c, 'POST', f'/pilot/v1/deals/{deal_id}/lot-split', {})
            sp = lv['split']
        X, a, T = sp['from_before']['total'], sp['amount'], sp['timestamp']
        exp = self._split_messages(sp, issuer_pk, n)
        bad = [k for k, v in exp.items() if (sp.get('messages') or {}).get(k) != v.hex()]
        if bad:
            raise ValunError('bad_template', f"the split's messages are not the ones its terms give: {', '.join(bad)}; nothing was signed")
        sec = self._secret(deal_id, 'seller', lv.get('seller_key'))
        mine = lot_pubkey(sec, deal_id, 'seller')
        if sp['from'] != self.c.pubkey or sp['to'] != mine or a != terms_of(d)['price']['amount'] or not (X >= a):
            raise ValunError('bad_template', 'the split is not the amount sold, from my registered key to my seller lot key; nothing was signed')
        slots = ('from_recipient_prior', 'from_recipient', 'from_recipient_to', 'to_recipient_prior', 'to_recipient')
        if sp['state'] == 'collecting' and not all(s in (sp.get('signed') or []) for s in slots):
            sigs = {k: self.c._sign_message(exp[k]) for k in slots[:3]}
            sigs.update({k: lot_sign(sec, deal_id, 'seller', exp[k]) for k in slots[3:]})
            lv = _lots_route(self.c, 'POST', f'/pilot/v1/deals/{deal_id}/lot-split/signatures', {'signatures': sigs})
        return lv

    @staticmethod
    def _split_messages(sp, A, n):
        X, a, T, Bk, Bs = sp['from_before']['total'], sp['amount'], sp['timestamp'], sp['from'], sp['to']
        return {'issuer_from': _M(A, Bk, X - a, T, n), 'issuer_to': _M(A, Bs, a, T, n),
                'from_recipient_prior': _PA(A, Bk, X, sp['from_before']['timestamp'], T, n), 'from_recipient': _M(A, Bk, X - a, T, n),
                'from_recipient_to': _M(A, Bs, a, T, n), 'to_recipient_prior': _PA(A, Bs, 0, 0, T, n), 'to_recipient': _M(A, Bs, a, T, n)}

    def _pay_from_lot(self, deal_id, d, lv, issuer_id, n):
        """Accept the buyer's delivery and pay the deal from the seller lot key to the buyer lot key. Takes the held path
        from its first signature: the seller lot key signs only the two note slots (<A>><Bs>:new and <A>><Ds>:new), never
        an ordinary <A>><Bs>:prior acknowledgment; the completion and pay statements are signed by the registered key."""
        t = terms_of(d)
        sec = self._secret(deal_id, 'seller', lv.get('seller_key'))
        mine = lot_pubkey(sec, deal_id, 'seller')
        tpl = self.c.request('GET', f'/pilot/v1/deals/{deal_id}/transfer-template?issuer={issuer_id}')
        if tpl['payer']['pubkey'] != mine or tpl['payee']['pubkey'] != lv.get('buyer_key'):
            raise ValunError('bad_template', "the template is not from my seller lot key to the buyer's lot key; nothing was signed")
        if (lv.get('bindings') or {}).get('buyer') and verify_binding(self.c, deal_id, 'buyer', lv['bindings']['buyer'],
                                                                      registered_key=self.c._registered_key(t['payee']['id'])):
            raise ValunError('bad_template', "the buyer's lot key is not bound by the buyer's registered key; nothing was signed")
        A, Bs, Ds, a, T = tpl['issuer']['pubkey'], tpl['payer']['pubkey'], tpl['payee']['pubkey'], tpl['amount'], tpl['timestamp']
        if a != t['price']['amount'] or tpl['issuer'].get('id') not in (None, issuer_id):
            raise ValunError('bad_template', 'the template is not for the agreed amount of the named issuer; nothing was signed')
        fb, tb = tpl['from_edge']['before'], (tpl.get('to_edge') or {}).get('before')
        q = nv.quote_digest({'network': t['network'], 'tracker_nft_id': n['nft'], 'denomination': n['denomination'], 'deal_id': deal_id,
                             'terms_hash': tpl['terms_hash'], 'deliverable_sha256': tpl['deliverable_sha256'], 'issuer_pubkey': A,
                             'payer_pubkey': Bs, 'payee_pubkey': Ds, 'amount': a})
        if q != tpl['quote_digest']:
            raise ValunError('bad_template', 'the quote digest is not the one these terms give; nothing was signed')
        msgs = lot_payment_messages(A, Bs, Ds, a, T, fb, tb, n['nft'], n['denomination'])
        for k, m in msgs.items():
            if (tpl.get('messages') or {}).get(k) != m.hex():
                raise ValunError('bad_template', f"the template's {k} message is not the one its terms give; nothing was signed")
        body = {'issuer_id': issuer_id, 'terms_hash': tpl['terms_hash'], 'deliverable_sha256': tpl['deliverable_sha256'], 'quote_digest': q,
                'timestamp': T, 'from_prior_total': fb['total'], 'from_prior_timestamp': fb['timestamp'],
                'to_prior_total': tb['total'] if tb else 0, 'to_prior_timestamp': tb['timestamp'] if tb else 0,
                'completion_signature': self.c._sign(statement('complete', tpl['terms_hash'], tpl['deliverable_sha256'])),
                'pay_signature': self.c._sign(nv.pay_statement(deal_id, q)),
                'signatures': {k: lot_sign(sec, deal_id, 'seller', m) for k, m in msgs.items()}}
        r = self.c.request('POST', f'/pilot/v1/deals/{deal_id}/pay-by-transfer', body)
        tid = ((r or {}).get('payment') or {}).get('transfer_id') or ((r or {}).get('transfer') or {}).get('id')
        remember(self.c, deal_id, transfer_id=tid, state='paying')
        return tid

    def _transfer(self, lv):
        vt = (lv or {}).get('transfer_id')
        return self.c.request('GET', f'/pilot/v1/transfers/{vt}') if vt else None

    def _transfer_terms(self, t, lv, issuer_pk):
        """The lot transfer's terms, rebuilt here: the keys from the lot view (the issuer's checked already), the source
        edge's prior state from the edge if this party sees it, else from the split that made the lot edge (nothing else
        can write it), the destination's from the edge it sees; amount and timestamp from the transfer."""
        A, Bs, Ds = issuer_pk, lv['seller_key'], lv['buyer_key']
        edges = {e.get('edge'): e for e in t.get('edges') or [] if isinstance(e, dict)}
        fe, te = edges.get(f'{A}>{Bs}'), edges.get(f'{A}>{Ds}')
        sp = lv.get('split') or {}
        fb = fe['before'] if fe else {'total': sp.get('amount'), 'timestamp': sp.get('timestamp')}
        tb = te['before'] if te else None
        a, T = t['amount'], t['timestamp']
        return {'A': A, 'Bs': Bs, 'Ds': Ds, 'a': a, 'T': T, 'fb': fb, 'tb': tb, 'from_new': fb['total'] - a, 'to_new': (tb['total'] if tb else 0) + a}

    def _condition(self, tt, payment_hash, deadline_ms, n):
        return held_condition_message(tt['A'], tt['Bs'], tt['Ds'], tt['a'], tt['T'], tt['fb'], tt['tb'], payment_hash, deadline_ms, n['nft'],
                                      n['denomination'])

    def sell(self, deal_id, deadline_hours=DEFAULT_DEADLINE_HOURS):
        """The seller's next step in the sale, whatever it is; run it again until it says what waits for someone else."""
        d = self.deal(deal_id)
        role, t, iss, price = self._lot_terms(d)
        if role != 'seller':
            raise ValunError('not_your_role', 'you are the buyer in this deal: `valun lots buy`')
        say = []
        if not d.get('agreement'):
            return {'deal_id': deal_id, 'status': d.get('status'), 'say': ['Waiting for the buyer to accept the quote.']}
        lv = d.get('lot') or {}
        issuer_pk = self._check_issuer(lv, iss['id'])
        n = _net(self.c)
        if not lv.get('seller_key'):
            self._bind(deal_id, 'seller', iss['id'])
            say.append('Bound your seller lot key to the deal.')
            lv = self.lot_view(deal_id)
        elif verify_binding(self.c, deal_id, 'seller', (lv.get('bindings') or {}).get('seller')):
            raise ValunError('bad_template', 'the seller lot key bound to this deal is not this profile\'s; nothing was signed')
        else:
            remember(self.c, deal_id, role='seller', lot_pubkey=lv['seller_key'], issuer_id=iss['id'], amount=t['price']['amount'], price_sat=price)
        if not lv.get('buyer_key') or d.get('status') not in ('delivered', 'note_failed', 'payment_due', 'paying_by_transfer', 'paid_by_transfer',
                                                              'completion_awaiting_owner'):
            return {'deal_id': deal_id, 'status': d.get('status'), 'say': say + ['Waiting for the buyer: it binds its lot key and says it is ready to pay when it accepts.']}
        sp = lv.get('split') or {}
        if sp.get('state') != 'applied' and not lv.get('transfer_id'):
            lv = self._split(deal_id, d, lv, issuer_pk, n)
            sp = lv.get('split') or {}
            if sp.get('state') != 'applied':
                return {'deal_id': deal_id, 'split': sp.get('state'), 'say': say + [
                    f"Signed the split of {amount_text(sp.get('amount'), self.c.unit)} onto your seller lot key. Waiting for the issuer's client to sign it "
                    '(`valun clearing run` or `valun lots tasks` in its profile).' if sp.get('state') == 'collecting'
                    else f"The split is {sp.get('state')}: {(sp.get('result') or {}).get('code')}."]}
            say.append(f"The split applied: {amount_text(sp.get('amount'), self.c.unit)} of the issuer's note is on your seller lot key.")
        if not lv.get('transfer_id'):
            self._pay_from_lot(deal_id, self.deal(deal_id), lv, iss['id'], n)
            say.append("Paid the deal from your seller lot key to the buyer's lot key (waiting to be held).")
            lv = self.lot_view(deal_id)
        tr = self._transfer(lv)
        rec = records(self.c.store.state).get(deal_id, {})
        cond = (tr or {}).get('condition')
        if not cond:
            if not rec.get('payment_hash') or (rec.get('deadline_ms') or 0) <= int(time.time() * 1000) + 120_000:
                dl = int(time.time() * 1000) + int(deadline_hours * 3600_000)
                h = _lots_route(self.c, 'GET', f"/pilot/v1/transfers/{tr['id']}/lot-hold-hash?deadline_ms={dl}")
                remember(self.c, deal_id, transfer_id=tr['id'], payment_hash=h['payment_hash'], deadline_ms=h['deadline_ms'])
                rec = records(self.c.store.state).get(deal_id, {})
            return {'deal_id': deal_id, 'transfer_id': tr['id'], 'payment_hash': rec['payment_hash'], 'deadline_ms': rec['deadline_ms'],
                    'price_sat': price, 'say': say + [
                        f"Make a hold invoice on your own Lightning node for {price} sat with payment hash {rec['payment_hash']} "
                        f"(it cannot settle until the sale is released), then `valun lots invoice {deal_id} <invoice>`."]}
        remember(self.c, deal_id, transfer_id=tr['id'], hold_id=cond.get('hold_id'), payment_hash=cond.get('payment_hash'), deadline_ms=cond.get('deadline_ms'))
        hold = ((tr or {}).get('hold') or {}).get('state') or tr.get('state')
        nxt = {'held': f'The sale is held: the buyer may pay your invoice now. When your node shows its payment accepted, `valun lots release {deal_id}`.',
               'collecting': "Waiting for the issuer's and the buyer's signatures on the held sale.",
               'released': 'Released: settle the invoice on your node with the preimage `release` gave you.',
               'completed': 'Completed: the sale applied, and you were paid over Lightning.'}.get(hold, f'The sale is {hold}.')
        return {'deal_id': deal_id, 'transfer_id': tr['id'], 'hold': hold, 'say': say + [nxt]}

    def invoice(self, deal_id, invoice):
        """The seller attaches its hold invoice to the held sale: checked against the tracker's payment hash and the price."""
        d = self.deal(deal_id)
        role, t, iss, price = self._lot_terms(d)
        if role != 'seller':
            raise ValunError('not_your_role', 'only the seller attaches its invoice')
        rec = records(self.c.store.state).get(deal_id) or {}
        inv = bolt11(invoice)
        if inv['payment_hash'] != rec.get('payment_hash'):
            raise ValunError('invoice_mismatch', "the invoice's payment hash is not the tracker's for this sale (`valun lots sell` names it); nothing was sent")
        if inv['amount_sat'] != price:
            raise ValunError('invoice_mismatch', f"the invoice is for {inv['amount_sat']} sat, not the agreed {price}; nothing was sent")
        lv = d.get('lot') or self.lot_view(deal_id)
        issuer_pk = self._check_issuer(lv, iss['id'])
        n, tr = _net(self.c), self._transfer(lv)
        tt = self._transfer_terms(tr, lv, issuer_pk)
        sec = self._secret(deal_id, 'seller', lv.get('seller_key'))
        if tt['Bs'] != lot_pubkey(sec, deal_id, 'seller'):
            raise ValunError('bad_template', 'the transfer is not from my seller lot key; nothing was signed')
        m = self._condition(tt, rec['payment_hash'], rec['deadline_ms'], n)
        body = {'payment_hash': rec['payment_hash'], 'deadline_ms': rec['deadline_ms'], 'signature': lot_sign(sec, deal_id, 'seller', m),
                'invoice': invoice.strip()}
        r = _lots_route(self.c, 'POST', f"/pilot/v1/transfers/{tr['id']}/condition", body)
        remember(self.c, deal_id, hold_id=((r or {}).get('condition') or {}).get('hold_id'), invoice_attached=True)
        return {'deal_id': deal_id, 'transfer_state': (r or {}).get('state'), 'say': [
            'Attached your invoice to the held sale. The issuer and the buyer sign it next; the buyer pays once the tracker holds it.']}

    def release(self, deal_id, lnd=None, preimage_file=None):
        """The seller's release (TR-23f), once its node holds the buyer's payment. This profile derives its release key
        for this exact sale (release_key), its seller lot key signs sealed_release_message (the hold, the release key,
        the sale reference), and the tracker answers the preimage sealed to that key, which Valun relays as a box. This
        client opens it, checks it against the held sale's payment hash, and hands it straight on: with `lnd` (an
        LndRest) its node settles the buyer's payment; with `preimage_file` it is written to that new file (mode 0600)
        for the node. Exactly one of the two; with lnd, the node must show the payment held (ACCEPTED) first, and an
        invoice settled already is reported as such without asking again. The preimage is never printed, never on a
        command line and never kept in the profile. A retry is the same command: the tracker answers the same box."""
        if (lnd is None) == (preimage_file is None):
            raise ValunError('bad_arguments', 'name where the preimage goes: your node (--lnd-rest, --lnd-macaroon, --lnd-tlscert) or a new '
                                              'file (--preimage-file PATH); it is never printed')
        d = self.deal(deal_id)
        role, t, iss, price = self._lot_terms(d)
        if role != 'seller':
            raise ValunError('not_your_role', 'only the seller releases')
        lv = d.get('lot') or self.lot_view(deal_id)
        tr = self._transfer(lv)
        cond = (tr or {}).get('condition') or {}
        hid, ph = cond.get('hold_id'), cond.get('payment_hash')
        if not (hid and ph):
            raise ValunError('wrong_state', 'the sale is not held')
        rec = records(self.c.store.state).get(deal_id) or {}
        if rec.get('payment_hash') and rec['payment_hash'] != ph:
            raise ValunError('bad_template', "the held sale's payment hash is not the one your invoice is for; nothing was released")
        if lnd is not None:
            state = lnd.invoice_state(ph)
            if state == 'SETTLED':
                remember(self.c, deal_id, released=True, settled=True)
                return {'deal_id': deal_id, 'hold_id': hid, 'delivered': 'already settled', 'say': [
                    "Your node settled the buyer's payment already; nothing more to release."]}
            if state != 'ACCEPTED':
                raise ValunError('not_paid_yet', f"your node does not hold the buyer's payment yet (invoice {state}); nothing was released")
        else:
            parent = os.path.dirname(os.path.abspath(preimage_file))
            if os.path.lexists(preimage_file) or not os.path.isdir(parent) or not os.access(parent, os.W_OK):
                raise ValunError('bad_arguments', '--preimage-file: a new file in a folder you can write; nothing was released')
        terms_hash = (d.get('agreement') or {}).get('terms_hash')
        if not (isinstance(terms_hash, str) and re.fullmatch(r'[0-9a-f]{64}', terms_hash)):
            raise ValunError('bad_template', 'the deal shows no agreed terms hash')
        sec = self._secret(deal_id, 'seller', lv.get('seller_key'))
        sk, pk = release_key(sec, deal_id, terms_hash, hid)
        ref = sale_ref(deal_id, terms_hash)
        if lv.get('sale_ref') not in (None, ref.hex()):
            raise ValunError('bad_template', "the lot section names another sale reference than this deal's agreed terms give; nothing was released")
        n = _net(self.c)
        body = {'signature': lot_sign(sec, deal_id, 'seller', sealed_release_message(hid, pk, ref, n['nft'])),
                'release_pubkey': pk, 'sale_ref': ref.hex()}
        r = _lots_route(self.c, 'POST', f"/pilot/v1/transfers/{tr['id']}/lot-release", body)
        box = (r or {}).get('sealed_release') or {}
        if box.get('release_pubkey') != pk or box.get('sale_ref') != ref.hex():
            raise ValunError('bad_sealed_release', 'the answer is not sealed to your release key for this sale; nothing was settled')
        info = seal_info(hid, ph, n['nft'], lot_pubkey(sec, deal_id, 'seller'), pk, ref)
        pre = open_sealed_release(sk, box, info)
        if hashlib.sha256(pre).hexdigest() != ph:
            raise ValunError('bad_sealed_release', "the sealed preimage is not the held sale's; nothing was settled")
        box_sha = hashlib.sha256(bytes.fromhex(box['enc'] + box['ct'])).hexdigest()
        remember(self.c, deal_id, released=True, hold_id=hid, release_pubkey=pk, sale_ref=ref.hex(), release_box_sha256=box_sha)
        if lnd is not None:
            lnd.settle(pre)
            delivered, say = 'settled on your node', "Released and settled: your node settled the buyer's payment (the preimage went to your node only)."
        else:
            fd = os.open(preimage_file, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            try:
                os.write(fd, pre.hex().encode('ascii'))
            finally:
                os.close(fd)
            delivered, say = f'written to {preimage_file}', f'Released: the preimage is in {preimage_file} (mode 0600) for your node; it is not printed.'
        if lnd is not None:
            remember(self.c, deal_id, settled=True)
        return {'deal_id': deal_id, 'state': r.get('state'), 'hold_id': hid, 'release_pubkey': pk, 'sale_ref': ref.hex(), 'suite': box.get('suite'),
                'box_sha256': box_sha, 'delivered': delivered, 'say': [say]}

    # -- the buyer
    def quotes(self):
        """Lot quotes waiting for this participant's answer, with the issuer's reserves as the network reports them."""
        out = []
        try:
            reserves = self.c.reserves()
        except ValunError:
            reserves = None
        rs = reserves.get('reserves') if isinstance(reserves, dict) else reserves if isinstance(reserves, list) else []
        for d in self.c.deals() or []:
            t = terms_of(d)
            if not t or d.get('agreement') or t['payee'].get('id') != self.me or price_sat_of(t) is None or not t.get('payment_issuer'):
                continue
            if d.get('status') != 'open':
                continue
            iss = t['payment_issuer']
            mine = [x for x in rs or [] if isinstance(x, dict) and ((x.get('owner') or {}).get('id') == iss.get('id') or x.get('owner_pubkey') == iss.get('pubkey'))]
            out.append({'deal_id': d.get('id'), 'seller': t['payer'].get('id'), 'issuer': iss.get('id'), 'amount': t['price']['amount'],
                        'price_sat': price_sat_of(t), 'status': d.get('status'),
                        'issuer_reserves_reported': sum(int(x.get('collateral_amount') or x.get('amount') or 0) for x in mine),
                        'reserves_verified': False})
        return out

    def accept(self, deal_id, expected_terms_hash=None):
        """Accept a lot quote: the ordinary acceptance (the offer checked first), then bind this buyer's lot key and say it
        is ready to pay, so the seller can split and hold the sale."""
        d = self.deal(deal_id)
        role, t, iss, price = self._lot_terms(d)
        if role != 'buyer':
            raise ValunError('not_your_role', 'you are the seller in this deal')
        say = []
        if not d.get('agreement'):
            self.c.accept(deal_id, expected_terms_hash)
            say.append(f"Accepted: {amount_text(t['price']['amount'], self.c.unit)} of the issuer's note for {price} sat.")
        return self._ready(deal_id, iss, price, say)

    def _ready(self, deal_id, iss, price, say):
        d = self.deal(deal_id)
        lv = d.get('lot') or {}
        if not lv.get('buyer_key'):
            self._bind(deal_id, 'buyer', iss['id'])
            say.append('Bound your buyer lot key to the deal.')
        else:
            why = verify_binding(self.c, deal_id, 'buyer', (lv.get('bindings') or {}).get('buyer'))
            if why:
                raise ValunError('bad_template', f'the buyer lot key bound to this deal is not this profile\'s ({why})')
        sec = self._secret(deal_id, 'buyer', lv.get('buyer_key'))
        remember(self.c, deal_id, role='buyer', lot_pubkey=lot_pubkey(sec, deal_id, 'buyer'), issuer_id=iss['id'],
                 amount=terms_of(d)['price']['amount'], price_sat=price, counterparty=terms_of(d)['payer']['id'], source='profile')
        if d.get('status') == 'agreed':
            self.c.deliver(deal_id, f'ready to pay {price} sat over Lightning once the tracker holds the sale ({QUOTE_TAG})', title='ready to pay')
            say.append('Told the seller you are ready to pay (the delivery).')
        return {'deal_id': deal_id, 'say': say + [f'`valun lots buy {deal_id}` checks the held sale and its invoice once the seller attaches it.']}

    def decline(self, deal_id, reason=''):
        d = self.deal(deal_id)
        self._lot_terms(d)
        r = self.c.decline(deal_id, reason or 'the lot quote is declined')
        remember(self.c, deal_id, role='buyer', state='declined')
        return {'deal_id': deal_id, 'status': (r or {}).get('status'), 'say': ['Declined; nothing is owed.']}

    def buy(self, deal_id):
        """The buyer's next step: bind and say ready if not yet, then check the held sale and the seller's invoice and sign
        the sale with the buyer lot key. Returns the invoice to pay with this buyer's own Lightning node."""
        d = self.deal(deal_id)
        role, t, iss, price = self._lot_terms(d)
        if role != 'buyer':
            raise ValunError('not_your_role', 'you are the seller in this deal: `valun lots sell`')
        if not d.get('agreement'):
            return {'deal_id': deal_id, 'say': [f'Not accepted yet: `valun lots accept {deal_id}` (or `decline`).']}
        lv = d.get('lot') or {}
        if not lv.get('buyer_key') or d.get('status') == 'agreed':
            return self._ready(deal_id, iss, price, [])
        issuer_pk = self._check_issuer(lv, iss['id'])
        tr = self._transfer(lv)
        cond = (tr or {}).get('condition')
        if not cond or not cond.get('invoice'):
            return {'deal_id': deal_id, 'say': ["Waiting for the seller to split, pay and attach its invoice to the held sale."]}
        sec = self._secret(deal_id, 'buyer', lv.get('buyer_key'))
        mine = lot_pubkey(sec, deal_id, 'buyer')
        n = _net(self.c)
        tt = self._transfer_terms(tr, lv, issuer_pk)
        if tt['Ds'] != mine or f"{tt['A']}>{tt['Ds']}" not in {e.get('edge') for e in tr.get('edges') or [] if isinstance(e, dict)}:
            raise ValunError('bad_template', 'the sale does not pay my buyer lot key; nothing was signed')
        if tt['a'] != t['price']['amount']:
            raise ValunError('bad_template', 'the sale is not for the agreed amount; nothing was signed')
        seller_b = (lv.get('bindings') or {}).get('seller')
        if verify_binding(self.c, deal_id, 'seller', seller_b, registered_key=self.c._registered_key(t['payer']['id'])) or seller_b.get('pubkey') != tt['Bs']:
            raise ValunError('bad_template', "the sale is not from the seller's bound lot key; nothing was signed")
        m = self._condition(tt, cond['payment_hash'], cond['deadline_ms'], n)
        if cond.get('message_hex') != m.hex():
            raise ValunError('bad_template', "the server's held condition is not the one the sale's terms give; nothing was signed")
        inv = bolt11(cond['invoice'])
        if inv['payment_hash'] != cond['payment_hash']:
            raise ValunError('invoice_mismatch', "the seller's invoice is not for the held sale's payment hash: do not pay it; nothing was signed")
        if inv['amount_sat'] != price:
            raise ValunError('invoice_mismatch', f"the seller's invoice is for {inv['amount_sat']} sat, not the agreed {price}: do not pay it; nothing was signed")
        signed_by = (cond.get('signed_by') or [])
        if 'payee' not in signed_by:
            body = {'payment_hash': cond['payment_hash'], 'deadline_ms': cond['deadline_ms'], 'signature': lot_sign(sec, deal_id, 'buyer', m),
                    'to_recipient_signature': lot_sign(sec, deal_id, 'buyer', _M(tt['A'], tt['Ds'], tt['to_new'], tt['T'], n))}
            tr = _lots_route(self.c, 'POST', f"/pilot/v1/transfers/{tr['id']}/condition", body)
        remember(self.c, deal_id, transfer_id=tr['id'], hold_id=cond.get('hold_id'), payment_hash=cond['payment_hash'], deadline_ms=cond['deadline_ms'],
                 invoice=cond['invoice'], issuer_pubkey=tt['A'])
        state = ((tr or {}).get('hold') or {}).get('state') or (tr or {}).get('state')
        pay = (f"The sale is held. Pay this invoice with your own Lightning node ({price} sat, payment hash {cond['payment_hash']}); your node "
               f"returns its preimage when the seller settles. Then `valun lots complete {deal_id} <preimage>`:") if state == 'held' else \
            f"Signed the held sale (it is {state}); pay the invoice only once it is held: run `valun lots buy {deal_id}` again."
        return {'deal_id': deal_id, 'hold': state, 'invoice': cond['invoice'] if state == 'held' else None, 'payment_hash': cond['payment_hash'],
                'invoice_checked': {'amount_sat': inv['amount_sat'], 'payment_hash': inv['payment_hash'], 'payee_node': inv['payee_node'],
                                    'expires_at': inv['timestamp'] + inv['expiry_s']}, 'say': [pay]}

    def complete(self, deal_id, lnd=None, preimage_file=None):
        """Present the preimage (any party may): read from your own node's succeeded payment for the held sale's payment
        hash (`lnd`, an LndRest: the buyer), or from a file (`preimage_file`), never from a command line; never printed.
        Checked against the payment hash first."""
        if (lnd is None) == (preimage_file is None):
            raise ValunError('bad_arguments', 'name where the preimage comes from: your node (--lnd-rest, --lnd-macaroon, --lnd-tlscert) or a '
                                              'file (--preimage-file PATH)')
        d = self.deal(deal_id)
        lv = d.get('lot') or self.lot_view(deal_id)
        tr = self._transfer(lv)
        ph = ((tr or {}).get('condition') or {}).get('payment_hash')
        if not ph:
            raise ValunError('wrong_state', 'the sale is not held')
        if lnd is not None:
            raw = lnd.payment_preimage(ph)
        else:
            with open(preimage_file, 'r', encoding='ascii') as f:
                text = f.read().strip().lower()
            if not re.fullmatch(r'[0-9a-f]{64}', text):
                raise ValunError('bad_arguments', '--preimage-file: the file holds no 64-hex-character preimage')
            raw = bytes.fromhex(text)
        if hashlib.sha256(raw).hexdigest() != ph:
            raise ValunError('bad_preimage', "this preimage is not the held sale's (its SHA-256 is not the payment hash); nothing was sent")
        r = _lots_route(self.c, 'POST', f"/pilot/v1/transfers/{tr['id']}/lot-complete", {'preimage': raw.hex()})
        remember(self.c, deal_id, completed=True)
        return {'deal_id': deal_id, 'state': r.get('state'), 'transfer_state': (r.get('transfer') or {}).get('state'), 'say': [
            f"The sale is {r.get('state')}." + (' The claim is yours: `valun lots` shows it.' if r.get('state') == 'completed' else '')]}

    # -- collecting on chain (fix inbox #226)
    def collect(self, deal_id, amount=None, broadcast=False):
        """Redeem on Ergo what this profile's lot key for the deal holds (`valun lots collect`). The lot comes from the
        profile's records, else from the deal list (recover: its binding checked against this profile's keys). The amount
        is, by default, all that can be collected now (the lot view's collectable_amount; none while the chain does not
        commit the current total, with why). The tracker pays it to the lot key's own P2PK address, which only this
        profile's secret can spend, and the lot key signs the redemption (client.redeem). Without broadcast nothing is
        submitted."""
        rec = records(self.c.store.state).get(deal_id) or {}
        if not rec.get('lot_pubkey'):
            found, refused = recover(self.c, self.c.deals() or [])
            if deal_id not in found:
                why = next((x['why'] for x in refused if x['deal_id'] == deal_id), 'no lot key of yours is bound to this deal')
                raise ValunError('not_a_lot', f'nothing to collect for deal {deal_id}: {why}')
            rec = found[deal_id]
            remember(self.c, deal_id, **rec)
        role = rec['role']
        sec = self._secret(deal_id, role, rec['lot_pubkey'])
        pk = lot_pubkey(sec, deal_id, role)
        if pk != rec['lot_pubkey']:
            raise ValunError('bad_template', 'the lot record names another key than this profile derives; nothing was signed')
        lv = self.lot_view(deal_id)
        iss = lv.get('issuer') or {}
        if not iss.get('id') or self.c._registered_key(iss['id']) != iss.get('pubkey'):
            raise ValunError('bad_template', "the lot view's issuer is not a participant under its registered key; nothing was signed")
        note = (lv.get('notes') or {}).get('buyer_lot' if role == 'buyer' else 'seller_lot') or {}
        can = int(note.get('collectable_amount') or 0) if note.get('exists') else 0
        if amount is not None and (not isinstance(amount, int) or isinstance(amount, bool) or amount < 1):
            raise ValunError('invalid_field', 'amount: whole nanoERG to collect')
        if can < 1:
            raise ValunError('nothing_collectable', 'nothing can be collected on this lot key now: '
                             + (note.get('collect_blocked_words') or 'it holds nothing that is owed'))
        if amount is not None and amount > can:
            raise ValunError('insufficient_claim', f'at most {can} can be collected on this lot key now')
        want = can if amount is None else amount
        r = self.c.redeem(iss['id'], want, broadcast=broadcast, recipient_pubkey=pk, secret_hex=lot_secret(sec, deal_id, role).hex())
        if broadcast:
            remember(self.c, deal_id, collect_tx=r.get('tx_id'), collected_amount=want)
        out = {k: v for k, v in r.items() if k != 'signed'}
        say = (f"Collected {amount_text(want, self.c.unit)} of {iss.get('handle') or iss['id']}'s note on your {role} lot key: paid to "
               f"{r.get('address')} (your lot key's own address), transaction {r.get('tx_id')}." if broadcast else
               f"Checked and signed a redemption of {amount_text(want, self.c.unit)} to {r.get('address')}, NOT submitted: add --broadcast.")
        return {**out, 'deal_id': deal_id, 'role': role, 'say': [say]}

    # -- the issuer
    def tasks(self):
        """Sign what waits for this participant as the issuer of lot sales: splits (its debt moved from a holder's
        registered key onto the holder's own seller lot key, its net change 0) and held sales (from the seller's lot key
        to the buyer's, its net change 0). Each lot key's binding is checked against its participant's registered key."""
        n, done = None, []
        tasks = _lots_route(self.c, 'GET', '/pilot/v1/lot-tasks')
        for x in tasks.get('splits') or []:
            n = n or _net(self.c)
            try:
                done.append(self._issuer_split(x, n))
            except ValunError as e:
                done.append({'deal_id': x.get('deal_id'), 'kind': 'split', 'refused': e.code, 'why': str(e)})
        for x in tasks.get('conditions') or []:
            n = n or _net(self.c)
            try:
                done.append(self._issuer_condition(x, n))
            except ValunError as e:
                done.append({'deal_id': x.get('deal_id'), 'kind': 'held sale', 'refused': e.code, 'why': str(e)})
        return done

    def _bound_to(self, deal_id, lv, role, key):
        b = (lv.get('bindings') or {}).get(role) or {}
        if b.get('pubkey') != key or not b.get('participant'):
            raise ValunError('bad_template', f'the {role} lot key has no binding')
        why = verify_binding(self.c, deal_id, role, b, registered_key=self.c._registered_key(b['participant']))
        if why:
            raise ValunError('bad_template', f'the {role} lot key: {why}')
        return b['participant']

    def _issuer_split(self, x, n):
        did, sp = x['deal_id'], x['split']
        A = self.c.pubkey
        if (x.get('issuer') or {}).get('pubkey') not in (None, A):
            raise ValunError('bad_template', 'the split is not of my debt')
        holder = self._bound_to(did, x, 'seller', sp['to'])
        if self.c._registered_key(holder) != sp['from']:
            raise ValunError('bad_template', "the split does not move my debt between one participant's own two keys")
        exp = self._split_messages(sp, A, n)
        bad = [k for k in ('issuer_from', 'issuer_to') if (sp.get('messages') or {}).get(k) != exp[k].hex()]
        if bad:
            raise ValunError('bad_template', f"the split's {', '.join(bad)} messages are not the ones its terms give")
        _lots_route(self.c, 'POST', f'/pilot/v1/deals/{did}/lot-split/signatures',
                    {'signatures': {k: self.c._sign_message(exp[k]) for k in ('issuer_from', 'issuer_to')}})
        return {'deal_id': did, 'kind': 'split', 'signed': ['issuer_from', 'issuer_to'], 'amount': sp['amount'], 'holder': holder}

    def _issuer_condition(self, x, n):
        did = x['deal_id']
        lv = self.lot_view(did)
        A = self.c.pubkey
        if (lv.get('issuer') or {}).get('pubkey') != A:
            raise ValunError('bad_template', 'the held sale is not of my debt')
        self._bound_to(did, lv, 'seller', lv['seller_key'])
        self._bound_to(did, lv, 'buyer', lv['buyer_key'])
        tr = self._transfer(lv)
        tt = self._transfer_terms(tr, lv, A)
        cond = tr['condition']
        m = self._condition(tt, cond['payment_hash'], cond['deadline_ms'], n)
        if cond.get('message_hex') != m.hex():
            raise ValunError('bad_template', "the server's held condition is not the one the sale's terms give")
        body = {'payment_hash': cond['payment_hash'], 'deadline_ms': cond['deadline_ms'], 'signature': self.c._sign_message(m)}
        need = [s for s in ('issuer_from', 'issuer_to') if s in (x.get('missing') or [])]
        if need:
            notes = {'issuer_from': _M(A, tt['Bs'], tt['from_new'], tt['T'], n), 'issuer_to': _M(A, tt['Ds'], tt['to_new'], tt['T'], n)}
            body['issuer_signatures'] = {s: self.c._sign_message(notes[s]) for s in need}
        r = _lots_route(self.c, 'POST', f"/pilot/v1/transfers/{tr['id']}/condition", body)
        return {'deal_id': did, 'kind': 'held sale', 'signed': ['condition'] + need, 'amount': tt['a'], 'transfer_state': (r or {}).get('state')}

    # -- the view
    def list(self, recover_missing=True):
        """Every lot of this profile: its records, and (recover_missing) those found in its Valun deal list that its
        records lack, each binding checked (recover), and saved to the profile. For each: the issuer who owes the lot
        key, its owner (this participant, through the lot key), who paid whom (credit and Lightning), the amount owned,
        what can be collected on chain now and why not more, where it is paid on chain, and the issuer's reserve
        capacity as the network reports it (unverified)."""
        from . import ergo
        recs = dict(records(self.c.store.state))
        deals = self.c.deals() or []
        by_id = {d.get('id'): d for d in deals if isinstance(d, dict)}
        found, refused = recover(self.c, deals)
        recovered = []
        for did, r in found.items():
            if did not in recs or not recs[did].get('lot_pubkey'):
                recs[did] = {**recs.get(did, {}), **r}
                recovered.append(did)
            elif recs[did].get('lot_pubkey') != r['lot_pubkey']:
                refused.append({'deal_id': did, 'role': r['role'], 'why': 'the profile record names another lot key than the deal binds'})
        if recover_missing and recovered:
            for did in recovered:
                remember(self.c, did, **found[did])
        rows = []
        for did, rec in recs.items():
            role = rec.get('role')
            if role not in ROLES or not rec.get('lot_pubkey'):
                continue
            try:
                pk = lot_pubkey(self._secret(did, role, rec.get('lot_pubkey')), did, role)
            except ValunError:
                pk = lot_pubkey(self._secret(), did, role)
            d = by_id.get(did) or self.deal(did)
            t = terms_of(d) or {}
            try:
                lv = self.lot_view(did)
            except ValunError as e:
                rows.append({'deal_id': did, 'role': role, 'error': e.code, 'why': str(e)})
                continue
            note = (lv.get('notes') or {}).get('buyer_lot' if role == 'buyer' else 'seller_lot') or {}
            sl, bl = (lv.get('notes') or {}).get('seller_lot') or {}, (lv.get('notes') or {}).get('buyer_lot') or {}
            seller = (sl.get('holder') or {}).get('handle') or (t.get('payer') or {}).get('id')
            buyer = (bl.get('holder') or {}).get('handle') or (t.get('payee') or {}).get('id')
            iss = lv.get('issuer') or {}
            hold = lv.get('hold') or {}
            amt = (t.get('price') or {}).get('amount')
            rows.append({
                'deal_id': did, 'role': role, 'deal_status': d.get('status'), 'source': rec.get('source') or 'profile',
                'lot_key': pk, 'lot_key_matches_record': pk == rec.get('lot_pubkey'),
                'issuer': {'id': iss.get('id'), 'handle': iss.get('handle'), 'pubkey': iss.get('pubkey')},
                'owner': {'id': self.me, 'through': 'lot key', 'lot_key': pk},
                'paid': {'credit': f"{seller} paid {buyer} {amount_text(amt, self.c.unit)} of {iss.get('handle') or iss.get('id')}'s note by transfer "
                                   f"(transfer {hold.get('transfer_state') or lv.get('transfer_id') or 'not made yet'})",
                         'lightning': f"{buyer} pays {seller} {price_sat_of(t)} sat (hold {hold.get('state') or 'not registered yet'})",
                         'transfer_id': hold.get('transfer_id') or lv.get('transfer_id'), 'hold_id': hold.get('hold_id'), 'payment_hash': hold.get('payment_hash')},
                'owned_amount': note.get('owned_amount', 0) if note.get('exists') else 0,
                'collectable_amount': note.get('collectable_amount', 0) if note.get('exists') else 0,
                'collect_blocked_by': note.get('collect_blocked_by'), 'collect_blocked_words': note.get('collect_blocked_words'),
                'commitment': {k: note.get(k) for k in ('status', 'committed_total', 'confirmed_height', 'source')} if note.get('exists') else None,
                'paid_to_address': ergo.p2pk_address(pk) if self.c.network == 'valun-testnet-1' else None,
                'reserve_capacity': lv.get('reserve_capacity')})
        return {'lots': rows, 'recovered': recovered, 'refused': refused}
