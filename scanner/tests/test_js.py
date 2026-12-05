"""Tests for the JavaScript (tree-sitter) detector."""
import pytest

pytest.importorskip("tree_sitter")
pytest.importorskip("tree_sitter_javascript")

from shorsight.detectors.javascript import JavaScriptDetector
from shorsight.knowledge.base import default_knowledge_base


def _scan(src: str, path: str = "t.js"):
    return JavaScriptDetector(default_knowledge_base()).scan(path, src)


def _canons(findings):
    return {f.algorithm.canonical for f in findings if f.algorithm}


def test_require_string_arg_md5():
    f = _scan("const crypto=require('crypto');\ncrypto.createHash('md5');\n")
    md5 = [x for x in f if x.algorithm and x.algorithm.canonical == "MD5"]
    assert md5 and md5[0].algorithm.classical.value == "broken"


def test_destructured_require():
    f = _scan("const {createHash}=require('crypto');\ncreateHash('sha256');\n")
    assert "SHA-256" in _canons(f)


def test_esm_import_and_sized_aead():
    src = "import crypto from 'crypto';\ncrypto.createCipheriv('aes-256-gcm', k, iv);\n"
    assert "AES-256-GCM" in _canons(_scan(src))


def test_cryptojs_member_symbol():
    f = _scan("const CryptoJS=require('crypto-js');\nCryptoJS.TripleDES.encrypt(m,k);\n")
    assert "3DES" in _canons(f)


def test_webcrypto_subtle_string():
    src = "import crypto from 'crypto';\ncrypto.subtle.digest('SHA-1', data);\n"
    assert "SHA-1" in _canons(_scan(src))


def test_jwt_algorithm_string_is_rsa():
    src = ("const jwt=require('jsonwebtoken');\n"
           "jwt.sign(p, k, { algorithm: 'RS256' });\n")
    assert "RSA" in _canons(_scan(src))


def test_rsa_modulus_length_from_options():
    src = ("const crypto=require('crypto');\n"
           "crypto.generateKeyPairSync('rsa', { modulusLength: 4096 });\n")
    assert "RSA-4096" in _canons(_scan(src))


def test_webcrypto_rsa_modulus_length():
    src = ("import crypto from 'crypto';\n"
           "crypto.subtle.generateKey({ name: 'RSASSA-PKCS1-v1_5', modulusLength: 2048,"
           " hash: 'SHA-256' }, true, ['sign']);\n")
    canons = _canons(_scan(src))
    assert "RSA-2048" in canons and "RSA" not in canons   # refined, not left generic


def test_webcrypto_ecdsa_named_curve():
    # scheme stays generic (ECDSA); the curve is a separate neutral EC-<curve>
    # asset — matches the Python detector + the benchmark ground-truth convention.
    src = ("import crypto from 'crypto';\n"
           "crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-384' }, true, ['sign']);\n")
    canons = _canons(_scan(src))
    assert "ECDSA" in canons and "EC-P384" in canons


def test_createecdh_curve_string():
    src = "const crypto=require('crypto');\ncrypto.createECDH('secp384r1');\n"
    assert "EC-P384" in _canons(_scan(src))


def test_sink_axios_and_fetch():
    f = _scan("const axios=require('axios');\naxios.post('https://x', d);\nfetch('https://y');\n")
    assert sum(1 for x in f if x.is_sink) >= 2


def test_browser_window_crypto_global():
    assert "SHA-256" in _canons(_scan("window.crypto.subtle.digest('SHA-256', d);"))
    assert "SHA-256" in _canons(_scan("globalThis.crypto.subtle.digest('SHA-256', d);"))


def test_typescript_file_with_type_annotations():
    src = ("import { createHash } from 'crypto';\n"
           "function h(d: Buffer): string { return createHash('sha256').digest('hex'); }\n")
    assert "SHA-256" in _canons(_scan(src, path="t.ts"))


def test_tsx_react_component_with_crypto():
    src = ("import CryptoJS from 'crypto-js';\n"
           "export const Hash = ({ d }: { d: string }) => {\n"
           "  const h = CryptoJS.MD5(d).toString();\n"
           "  return <div className=\"hash\">{h}</div>;\n"
           "};\n")
    assert "MD5" in _canons(_scan(src, path="Hash.tsx"))


def test_vue_sfc_script_setup_ts():
    src = ("<template>\n"
           "  <div>md5 sha256 aes</div>\n"          # template text must NOT be detected
           "</template>\n"
           "<script setup lang=\"ts\">\n"
           "import { createHash } from 'crypto';\n"
           "const h: string = createHash('sha256').digest('hex');\n"
           "</script>\n")
    canons = _canons(_scan(src, path="App.vue"))
    assert "SHA-256" in canons
    assert "MD5" not in canons                       # the word in <template> is ignored


def test_vue_preserves_original_line_numbers():
    src = ("<template><p/></template>\n"             # line 1
           "<script>\n"                              # line 2
           "const crypto = require('crypto');\n"     # line 3
           "crypto.createHash('md5');\n"             # line 4
           "</script>\n")
    f = _scan(src, path="C.vue")
    md5 = [x for x in f if x.algorithm and x.algorithm.canonical == "MD5"]
    assert md5 and md5[0].location.line == 4         # points at the real SFC line


def test_svelte_sfc():
    src = ("<script>\n"
           "import CryptoJS from 'crypto-js';\n"
           "const h = CryptoJS.SHA256(data);\n"
           "</script>\n"
           "<h1>{h}</h1>\n")
    assert "SHA-256" in _canons(_scan(src, path="App.svelte"))


def test_noble_post_quantum_named_imports():
    src = ("import { ml_dsa65 } from '@noble/post-quantum/ml-dsa.js';\n"
           "import { ml_kem1024 } from '@noble/post-quantum/ml-kem.js';\n"
           "ml_dsa65.sign(m, k);\n"
           "ml_kem1024.encapsulate(pub);\n")
    c = _canons(_scan(src, path="worker.ts"))
    assert {"ML-DSA-65", "ML-KEM-1024"} <= c


def test_noble_slh_dsa_keeps_its_parameter_set():
    """SLH-DSA's parameter set is not a detail: 128s and 128f are the same security level
    traded off against each other (small signatures vs fast signing), which is exactly what
    a caller picks between. Collapsing both onto a bare "SLH-DSA" loses the decision."""
    src = ("import { slh_dsa_sha2_128s, slh_dsa_sha2_128f } "
           "from '@noble/post-quantum/slh-dsa.js';\n"
           "slh_dsa_sha2_128s.sign(m, k);\n"
           "slh_dsa_sha2_128f.sign(m, k);\n")
    c = _canons(_scan(src, path="worker.ts"))
    assert {"SLH-DSA-SHA2-128s", "SLH-DSA-SHA2-128f"} <= c


def test_webcrypto_aes_key_length_refines_the_algorithm():
    """WebCrypto puts the key size in a sibling `length`, never in the name. Reporting a
    bare AES-GCM drops the security-relevant half of the statement."""
    src = "crypto.subtle.generateKey({ name: 'AES-GCM', length: 256 }, true, ['encrypt']);"
    c = _canons(_scan(src, path="w.ts"))
    assert "AES-256-GCM" in c and "AES-GCM" not in c


def test_webcrypto_aes_without_a_length_stays_generic():
    """No literal length in the source — report AES-GCM, do not assume 256."""
    src = "crypto.subtle.encrypt({ name: 'AES-GCM', iv }, key, data);"
    c = _canons(_scan(src, path="w.ts"))
    assert "AES-GCM" in c and not any(x.startswith("AES-") and x != "AES-GCM" for x in c)


def test_namespace_property_is_the_only_mention_of_the_algorithm():
    """The real shape in @noble-based code: the algorithm object is picked in a helper and
    called later through a variable, so the property access is the only place the parameter
    set is written down. A call-expression-only walk sees nothing here."""
    src = ("async function getSlhDsa(v) {\n"
           "  const mod = await import('@noble/post-quantum/slh-dsa.js');\n"
           "  return v === 's' ? mod.slh_dsa_sha2_128s : mod.slh_dsa_sha2_128f;\n"
           "}\n")
    c = _canons(_scan(src, path="worker.ts"))
    assert {"SLH-DSA-SHA2-128s", "SLH-DSA-SHA2-128f"} <= c


def test_namespace_property_not_double_counted_when_called():
    """The same access as a direct call must stay a single finding."""
    src = ("const mod = await import('@noble/post-quantum/slh-dsa.js');\n"
           "mod.slh_dsa_sha2_128f.keygen();\n")
    algos = [f for f in _scan(src, path="worker.ts")
             if f.algorithm and f.algorithm.canonical == "SLH-DSA-SHA2-128f"]
    assert len(algos) == 1, algos


def test_liboqs_factory_name_carries_the_parameter_set():
    """liboqs-js exposes its parameter set only in the factory name."""
    src = ("const { createFrodoKEM1344AES } = await import('@oqs/liboqs-js');\n"
           "const kem = await createFrodoKEM1344AES();\n")
    assert "FrodoKEM-1344-AES" in _canons(_scan(src, path="worker.ts"))


def test_unparameterised_pqc_import_stays_generic():
    """The other half of the same rule: the `mceliece` package names no parameter set in
    the source, so the honest answer is the generic asset — not a guessed 8192128."""
    src = ("const { mceliece } = await import('mceliece');\n"
           "const { publicKey } = await mceliece.keyPair();\n")
    c = _canons(_scan(src, path="worker.ts"))
    assert "Classic-McEliece" in c
    assert not any(x.startswith("Classic-McEliece-") for x in c)


def test_noble_x25519_not_misread_as_ed25519():
    # the @noble module path is ed25519.js but the binding is x25519
    src = ("import { x25519 } from '@noble/curves/ed25519.js';\n"
           "x25519.getPublicKey(secret);\n")
    c = _canons(_scan(src, path="worker.ts"))
    assert "X25519" in c and "Ed25519" not in c


def test_noble_p256_signature():
    # @noble curve bindings resolve to the neutral EC-<curve> (corpus convention),
    # not a composite ECDSA-P256 — consistent with the WebCrypto/curve-string paths
    src = ("import { p256 } from '@noble/curves/nist.js';\np256.sign(hash, key);\n")
    assert "EC-P256" in _canons(_scan(src, path="worker.ts"))


def test_dynamic_import_namespace_slh_dsa():
    src = ("const mod = await import('@noble/post-quantum/slh-dsa.js');\n"
           "mod.slh_dsa_sha2_128f.keygen();\n")
    # the binding names the parameter set, so the finding does too
    assert "SLH-DSA-SHA2-128f" in _canons(_scan(src, path="worker.ts"))


def test_dynamic_import_destructured_frodokem_and_mceliece():
    src = ("const { createFrodoKEM1344AES } = await import('@oqs/liboqs-js');\n"
           "createFrodoKEM1344AES();\n"
           "const { mceliece } = await import('mceliece');\n"
           "mceliece.keygen();\n")
    c = _canons(_scan(src, path="worker.ts"))
    # liboqs-js names its parameter set in the factory, the mceliece package does not
    assert "FrodoKEM-1344-AES" in c and "Classic-McEliece" in c


def test_webcrypto_hkdf_string():
    src = "crypto.subtle.importKey('raw', ikm, 'HKDF', false, ['deriveKey']);"
    assert "HKDF" in _canons(_scan(src, path="w.ts"))


def test_html_inline_webcrypto():
    src = ("<html><body>\n"
           "<script>\n"
           "window.crypto.subtle.digest('SHA-256', d);\n"
           "</script>\n"
           "<p>md5 here</p></body></html>\n")
    c = _canons(_scan(src, path="index.html"))
    assert "SHA-256" in c and "MD5" not in c          # body text ignored


def test_html_global_cryptojs_via_cdn():
    src = ('<script src="https://cdn/crypto-js.min.js"></script>\n'
           "<script>const h = CryptoJS.MD5(x).toString();</script>\n")
    assert "MD5" in _canons(_scan(src, path="page.html"))


def test_html_non_js_script_block_skipped():
    src = ('<script type="application/json">{"alg":"sha256"}</script>\n'
           '<script>window.crypto.subtle.digest("SHA-1", d);</script>\n')
    assert "SHA-1" in _canons(_scan(src, path="x.html"))


def test_tsx_webcrypto_rsa_with_generics():
    src = ("const key = await window.crypto.subtle.generateKey(\n"
           "  { name: 'RSA-OAEP', modulusLength: 2048, hash: 'SHA-256' },\n"
           "  true, ['encrypt'] as KeyUsage[]);\n")
    canons = _canons(_scan(src, path="keys.tsx"))
    assert "RSA-2048" in canons


# --- WebCrypto AlgorithmIdentifier object literals (returned by a helper) ------

def test_webcrypto_object_via_helper_not_direct_arg():
    # the algorithm object is built in a helper and passed to subtle by reference,
    # so the name is never a direct call argument — the object-shape pass recovers it
    src = ("import crypto from 'crypto';\n"
           "function alg() { return { name: 'ECDSA', namedCurve: 'P-384' }; }\n"
           "crypto.subtle.sign(alg(), key, data);\n")
    c = _canons(_scan(src))
    assert "ECDSA" in c and "EC-P384" in c


def test_webcrypto_object_precision_non_crypto_file():
    # no WebCrypto usage and no WebCrypto sibling key -> a {name:'AES'} config object
    # must NOT be mistaken for a crypto algorithm descriptor
    src = "const opts = { name: 'AES', label: 'x' };\nexport default opts;\n"
    assert "AES" not in _canons(_scan(src))


# --- JWA identifier recognition (delegated crypto) ----------------------------

def test_jwa_identifier_recognition_delegated():
    src = ("const jws = require('jws');\n"
           "const ALGS = ['RS256', 'ES384', 'HS512'];\n"
           "module.exports = (alg) => jws.createSign({ header: { alg } });\n")
    c = _canons(_scan(src))
    assert {"RSA", "ECDSA", "HMAC", "SHA-256", "SHA-384", "SHA-512"} <= c


def test_jwa_single_token_does_not_fire():
    # density guard: a lone JWA-looking string is not enough to claim crypto
    assert _canons(_scan("const label = 'ES256';\nconsole.log(label);\n")) == set()


def test_jwa_single_token_fires_with_jose_import():
    # one JWA token IS enough when the file imports a JOSE/JWT library (VAPID pattern)
    src = ("const jws = require('jws');\n"
           "module.exports = (p, k) => jws.sign({ header: { alg: 'ES256' }, payload: p, secret: k });\n")
    assert {"ECDSA", "SHA-256"} <= _canons(_scan(src))


def test_createecdh_emits_ecdh_scheme():
    # createECDH is the Node ECDH constructor -> emit the ECDH scheme (+ the curve)
    src = "const crypto=require('crypto');\nconst c = crypto.createECDH('prime256v1');\n"
    c = _canons(_scan(src))
    assert "ECDH" in c and "EC-P256" in c


def test_createecdh_variable_curve_dataflow():
    # variable curve argument -> recover the curve from the file's own config
    src = ("const crypto = require('crypto');\n"
           "let curve;\n"
           "switch (name) { case 'P-384': curve = 'secp384r1'; break; }\n"
           "crypto.createECDH(curve);\n")
    c = _canons(_scan(src))
    assert "ECDH" in c and "EC-P384" in c


def test_createecdh_via_wrapper_module():
    # createECDH reached through an unresolved wrapper (helpers.nodeCrypto.createECDH)
    src = ("const helpers = require('./helpers');\n"
           "let curve;\n"
           "if (x) { curve = 'prime256v1'; }\n"
           "helpers.nodeCrypto.createECDH(curve);\n")
    c = _canons(_scan(src))
    assert "ECDH" in c and "EC-P256" in c


def test_hkdf_sha_identifiers():
    # HKDF-SHA-* algorithm identifiers (node-jose registry array) decompose to HKDF + hash
    src = "const ALGS = ['HKDF-SHA-256', 'HKDF-SHA-512'];\nmodule.exports = ALGS;\n"
    assert {"HKDF", "SHA-256", "SHA-512"} <= _canons(_scan(src))


def test_noble_ripemd160():
    src = "import { ripemd160 } from '@noble/hashes/ripemd160';\nripemd160(data);\n"
    assert "RIPEMD-160" in _canons(_scan(src, path="w.ts"))


def test_keytype_asymmetric_key_object():
    # one-shot KeyObject API: algorithm recovered from asymmetricKeyType branches
    src = ("const { createPrivateKey } = require('crypto');\n"
           "function check(key) {\n"
           "  if (key.asymmetricKeyType !== 'ed25519') throw new Error('x');\n"
           "  if (key.asymmetricKeyType === 'rsa') return 1;\n"
           "}\n")
    assert {"Ed25519", "RSA"} <= _canons(_scan(src))


def test_keytype_ec_with_named_curve():
    src = ("const crypto = require('crypto');\n"
           "if (key.asymmetricKeyType !== 'ec') throw 0;\n"
           "if (key.asymmetricKeyDetails.namedCurve !== 'secp384r1') throw 0;\n")
    c = _canons(_scan(src))
    assert "ECDSA" in c and "EC-P384" in c


def test_keytype_gate_requires_asymmetrickeytype():
    # without the KeyObject property, bare 'rsa'/'ec' strings are not crypto
    src = "const x = { type: 'ec', name: 'rsa' };\nmodule.exports = x;\n"
    assert _canons(_scan(src)) == set()


def test_node_hkdf_sink():
    src = "const crypto = require('crypto');\ncrypto.hkdfSync('sha384', key, salt, info, 32);\n"
    assert "HKDF" in _canons(_scan(src))


# --- intra-file data-flow recovery for variable sink arguments ----------------

def test_dataflow_variable_cipher_from_config():
    src = ("const Crypto = require('crypto');\n"
           "const defaults = { algorithm: 'aes-256-cbc' };\n"
           "function enc(opts, data) {\n"
           "  const c = Crypto.createCipheriv(opts.algorithm, key, iv);\n"
           "  const h = Crypto.createHmac(opts.algorithm, key);\n"
           "  return [c, h];\n"
           "}\n")
    f = _scan(src)
    c = _canons(f)
    assert "AES-256-CBC" in c          # recovered from the in-file config object
    assert "HMAC" in c                 # inherent to createHmac
    aes = next(x for x in f if x.algorithm and x.algorithm.canonical == "AES-256-CBC")
    assert aes.confidence_level == "name-only"   # heuristic resolution, flagged


def test_dataflow_not_triggered_without_variable_sink():
    # a literal-arg sink does not open the file to broad string mining
    src = ("const Crypto = require('crypto');\n"
           "const note = 'aes-256-cbc';\n"
           "Crypto.createHash('sha256').update(d);\n")
    c = _canons(_scan(src))
    assert "SHA-256" in c
    assert "AES-256-CBC" not in c      # stray string is not data-flow-mined


# --- precision: observations and labels are not crypto use (2026-11) ----------

def test_keytype_of_peer_certificate_over_tls_is_not_crypto():
    # classifying a scanned server's certificate key over node:tls is an observation:
    # the file never does crypto with the key, so no RSA/ECDSA/EdDSA asset
    src = ("import tls from 'node:tls';\n"
           "export function certSummary(cert) {\n"
           "  const type = cert.publicKey?.asymmetricKeyType ?? 'unknown';\n"
           "  if (type === 'rsa' || type === 'rsa-pss') return 'rsa';\n"
           "  else if (type === 'ec') return 'ecdsa';\n"
           "  else if (type === 'ed25519' || type === 'ed448') return 'eddsa';\n"
           "}\n")
    c = _canons(_scan(src, path="probe.mjs"))
    assert not {"RSA", "ECDSA", "Ed25519", "Ed448"} & c


def test_jwa_tokens_in_a_label_table_are_not_jwa():
    # DNSSEC algorithm numbers -> display names: 'Ed25519'/'Ed448' are labels here
    src = ("import { ml_dsa65 } from '@noble/post-quantum/ml-dsa.js';\n"
           "export const DNSSEC = { '8': 'RSA/SHA-256', '13': 'ECDSA P-256', "
           "'15': 'Ed25519', '16': 'Ed448' };\n")
    c = _canons(_scan(src, path="lagebild.ts"))
    assert not {"Ed25519", "Ed448"} & c


def test_jwa_object_values_without_labels_still_fire():
    src = "const KEYS = { a: { alg: 'ES256' }, b: { alg: 'RS256' } };\nmodule.exports = KEYS;\n"
    assert {"ECDSA", "RSA"} <= _canons(_scan(src))


def test_sink_needs_an_import_binding():
    # a local array called `ws` is not the npm package ws
    src = "function kib(...ws) { return ws.reduce((s, w) => s + w.n, 0); }\n"
    assert not any(f.is_sink for f in _scan(src, path="r.tsx"))


def test_sink_through_imported_module_still_fires():
    src = "const https = require('https');\nhttps.request({ host: 'x' });\n"
    assert any(f.is_sink for f in _scan(src))
