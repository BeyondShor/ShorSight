"""Tests for the Python (ast) detector — focused on the gap fixes."""
from shorsight.detectors import PythonDetector
from shorsight.knowledge.base import default_knowledge_base


def _canons(src: str, path: str = "t.py"):
    findings = PythonDetector(default_knowledge_base()).scan(path, src)
    return {f.algorithm.canonical for f in findings if f.algorithm}


def test_ecdh_exchange_symbol():
    # privkey.exchange(ec.ECDH(), pubkey) — the ec.ECDH symbol is ECDH key agreement
    src = ("from cryptography.hazmat.primitives.asymmetric import ec\n"
           "shared = priv.exchange(ec.ECDH(), pub)\n")
    assert "ECDH" in _canons(src)


def test_brainpool_curve_symbols():
    src = ("from cryptography.hazmat.primitives.asymmetric import ec\n"
           "a = ec.BrainpoolP256R1()\nb = ec.BrainpoolP384R1()\nc = ec.BrainpoolP512R1()\n")
    assert {"EC-BP256", "EC-BP384", "EC-BP512"} <= _canons(src)


def test_ssh_kex_identifier_recognition():
    # DH groups are raw modexp with no library symbol — recognized via the KEX name
    src = ("_preferred_kex = (\n"
           "    'ecdh-sha2-nistp256',\n"
           "    'diffie-hellman-group14-sha256',\n"
           "    'diffie-hellman-group16-sha512',\n"
           "    'curve25519-sha256@libssh.org',\n"
           ")\n")
    c = _canons(src)
    assert {"DH", "ECDH", "EC-P256", "X25519", "SHA-256", "SHA-512"} <= c


def test_ssh_kex_single_identifier_does_not_fire():
    # density guard: one lone identifier is not enough to claim a protocol
    src = "name = 'diffie-hellman-group14-sha256'\n"
    assert _canons(src) == set()


def test_pyca_cryptography_pqc_and_argon2_modules():
    # pyca/cryptography >= 47 ships ML-KEM / ML-DSA (and Argon2 KDFs); the parameter set is
    # in the class name, so each resolves to its exact FIPS 203/204 parameter set
    src = ("from cryptography.hazmat.primitives.asymmetric import mlkem, mldsa\n"
           "from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA87PrivateKey\n"
           "from cryptography.hazmat.primitives.kdf.argon2 import Argon2id\n"
           "kem = mlkem.MLKEM1024PrivateKey.generate()\n"
           "pub = mlkem.MLKEM768PublicKey.from_public_bytes(b'')\n"
           "sig = mldsa.MLDSA65PrivateKey.generate().sign(b'm')\n"
           "k = MLDSA87PrivateKey.generate()\n"
           "kdf = Argon2id(salt=b'0' * 16, length=32, iterations=1, lanes=4, memory_cost=65536)\n")
    assert {"ML-KEM-1024", "ML-KEM-768", "ML-DSA-65", "ML-DSA-87", "Argon2"} <= _canons(src)
