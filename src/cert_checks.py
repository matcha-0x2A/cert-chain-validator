from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import padding, rsa, ec
from cryptography.hazmat.primitives import hashes
from cryptography.exceptions import InvalidSignature
from datetime import datetime, timezone
import hashlib

# Paramètres des courbes NIST
NIST_P256 = {
    'p': 0xffffffff00000001000000000000000000000000ffffffffffffffffffffffff,
    'a': 0xffffffff00000001000000000000000000000000fffffffffffffffffffffffc,
    'b': 0x5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604b,
    'G': (0x6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296,
          0x4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5),
    'n': 0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551
}

NIST_P384 = {
    'p': 0xfffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffeffffffff0000000000000000ffffffff,
    'a': 0xfffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffeffffffff0000000000000000fffffffc,
    'b': 0xb3312fa7e23ee7e4988e056be3f82d19181d9c6efe8141120314088f5013875ac656398d8a2ed19d2a85c8edd3ec2aef,
    'G': (0xaa87ca22be8b05378eb1c71ef320ad746e1d3b628ba79b9859f741e082542a385502f25dbf55296c3a545e3872760ab7,
          0x3617de4a96262c6f5d9e98bf9292dc29f8f41dbd289a147ce9da3113b5f0b8c00a60b1ce1d7e819d7a431d7c90ea0e5f),
    'n': 0xffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf581a0db248b0a77aecec196accc52973
}

def mod_inverse(k, p):
    """Calcule l'inverse modulaire de k modulo p."""
    def extended_gcd(a, b):
        if a == 0:
            return b, 0, 1
        gcd, x1, y1 = extended_gcd(b % a, a)
        x = y1 - (b // a) * x1
        y = x1
        return gcd, x, y
    
    k = k % p
    gcd, x, _ = extended_gcd(k, p)
    if gcd != 1:
        print(f"Erreur : gcd({k}, {p}) = {gcd}, pas d'inverse modulaire")
        return None
    return x % p

def point_add(P, Q, p, a):
    if P is None:
        return Q
    if Q is None:
        return P
    x1, y1 = P
    x2, y2 = Q
    if x1 == x2 and y1 != y2:
        return None
    
    if P == Q:
        if y1 == 0:
            return None
        m = (3 * x1 * x1 + a) * mod_inverse(2 * y1, p) % p
    else:
        dx = (x2 - x1) % p
        dy = (y2 - y1) % p
        inv_dx = mod_inverse(dx, p)
        if inv_dx is None:
            print(f"Erreur dans point_add : dx = {dx} n'a pas d'inverse modulo p")
            return None
        m = dy * inv_dx % p
    
    x3 = (m * m - x1 - x2) % p
    y3 = (m * (x1 - x3) - y1) % p
    return (x3, y3)

def point_mult(k, P, p, a):
    k = k % p
    result = None
    addend = P
    while k:
        if k & 1:
            result = point_add(result, addend, p, a)
            if result is None:
                print(f"Erreur dans point_mult : addition retourne None pour k={k}")
                return None
        addend = point_add(addend, addend, p, a)
        if addend is None:
            print(f"Erreur dans point_mult : doublement retourne None pour k={k}")
            return None
        k >>= 1
    return result

def check_basic_properties(certificate, is_root=False):
    subject = certificate.subject
    issuer = certificate.issuer
    print(f"Sujet : {subject.rfc4514_string()}")
    print(f"Émetteur : {issuer.rfc4514_string()}")
    if is_root and subject != issuer:
        print("Attention : Le certificat racine n'est pas autosigné (chaîne incomplète ?).")
        return True
    if is_root:
        print("Le certificat est autosigné (racine).")
    return True

def check_key_usage(certificate, is_root=False, is_leaf=False):
    try:
        key_usage = certificate.extensions.get_extension_for_class(x509.KeyUsage)
        has_key_cert_sign = key_usage.value.key_cert_sign
        if is_root:
            if not has_key_cert_sign:
                print("Erreur : keyCertSign absent (requis pour une racine).")
                return False
            print("KeyUsage : keyCertSign présent (valide pour une racine).")
        elif is_leaf:
            if has_key_cert_sign:
                print("Attention : keyCertSign présent (inattendu pour une feuille).")
            else:
                print("KeyUsage : keyCertSign absent (correct pour une feuille).")
        else:
            if not has_key_cert_sign:
                print("Erreur : keyCertSign absent (requis pour un intermédiaire).")
                return False
            print("KeyUsage : keyCertSign présent (valide pour un intermédiaire).")
        return True
    except x509.ExtensionNotFound:
        print("Erreur : L'extension KeyUsage est absente.")
        return False

def check_basic_constraints(certificate, is_root=False, is_leaf=False):
    try:
        bc = certificate.extensions.get_extension_for_class(x509.BasicConstraints)
        is_ca = bc.value.ca
        if is_root or (not is_leaf):
            if not is_ca:
                print("Erreur : BasicConstraints CA:FALSE (doit être TRUE pour CA).")
                return False
            print("BasicConstraints : CA:TRUE (valide pour CA).")
        else:
            if is_ca:
                print("Erreur : BasicConstraints CA:TRUE (doit être FALSE pour feuille).")
                return False
            print("BasicConstraints : CA:FALSE (valide pour feuille).")
        return True
    except x509.ExtensionNotFound:
        print("Erreur : L'extension BasicConstraints est absente.")
        return False

def check_validity(certificate):
    now = datetime.now(timezone.utc)
    not_before = certificate.not_valid_before_utc
    not_after = certificate.not_valid_after_utc
    print(f"Valide à partir de : {not_before}")
    print(f"Valide jusqu'à : {not_after}")
    if not_before <= now <= not_after:
        print("Le certificat est actuellement valide.")
        return True
    print("Erreur : Le certificat n'est pas valide à la date actuelle.")
    return False

def check_signature_algorithm(certificate):
    algo_name = certificate.signature_algorithm_oid._name.lower()
    if "sha1" in algo_name:
        print("Avertissement : Algorithme de signature SHA-1 détecté (toléré pour racines historiques).")
        return True
    print(f"Algorithme de signature valide : {algo_name}")
    return True

def manual_rsa_verify(cert, issuer):
    """Vérifie manuellement la signature RSA en utilisant des calculs sur grands nombres."""
    if not isinstance(issuer.public_key(), rsa.RSAPublicKey):
        print("Erreur : La clé publique de l'émetteur n'est pas RSA.")
        return False
    
    signature = cert.signature
    tbs = cert.tbs_certificate_bytes
    public_key = issuer.public_key()
    
    n = public_key.public_numbers().n
    e = public_key.public_numbers().e

    # Convertit la signature en un entier 
    signature_int = int.from_bytes(signature, byteorder='big')
    
    # Décrypte la signature en utilisant la clé publique (signature^e mod n)
    decrypted_int = pow(signature_int, e, n)

    key_size_bytes = (public_key.key_size + 7) // 8
    decrypted_bytes = decrypted_int.to_bytes(key_size_bytes, byteorder='big')
    
    # Calcule le hachage des données TBS
    hash_algo = cert.signature_hash_algorithm
    hasher = hashes.Hash(hash_algo)
    hasher.update(tbs)
    tbs_hash = hasher.finalize()
    
    # Construit le DigestInfo 
    algo_name = cert.signature_algorithm_oid._name.lower()
    if "sha256" in algo_name:
        digest_info = (
            b'\x30\x31\x30\x0d\x06\x09\x60\x86\x48\x01\x65\x03\x04\x02\x01'
            b'\x05\x00\x04\x20' + tbs_hash
        )
    elif "sha1" in algo_name:
        digest_info = (
            b'\x30\x21\x30\x09\x06\x05\x2b\x0e\x03\x02\x1a'
            b'\x05\x00\x04\x14' + tbs_hash
        )
    else:
        print("Erreur : Algorithme de hachage non supporté pour RSA.")
        return False
    
    # Construit le padding PKCS#1 v1.5
    padding_length = key_size_bytes - len(digest_info) - 3
    if padding_length < 8:
        print("Erreur : Taille de clé insuffisante pour le padding PKCS#1 v1.5.")
        return False
    
    expected_padding = b'\x00\x01' + (b'\xff' * padding_length) + b'\x00' + digest_info
    
    if decrypted_bytes == expected_padding:
        print("Signature RSA valide (vérification manuelle avec grands nombres).")
        return True
    else:
        print(f"Erreur : Signature RSA invalide (vérification manuelle).")
        print(f"Décrypté : {decrypted_bytes.hex()[:64]}...")
        print(f"Attendu : {expected_padding.hex()[:64]}...")
        return False

def manual_ecdsa_verify(cert, issuer, debug=False):
    """Vérifie manuellement la signature ECDSA avec calculs sur courbe elliptique."""
    if not isinstance(issuer.public_key(), ec.EllipticCurvePublicKey):
        print("Erreur : La clé publique de l'émetteur n'est pas ECDSA.")
        return False
    
    signature = cert.signature
    tbs = cert.tbs_certificate_bytes
    public_key = issuer.public_key()
    
    # Paramètres de la courbe selon le type de clé
    curve_name = public_key.curve.name
    if curve_name == 'secp256r1':
        params = NIST_P256
        hashfunc = hashlib.sha256
    elif curve_name == 'secp384r1':
        params = NIST_P384
        hashfunc = hashlib.sha384
    else:
        print(f"Erreur : Courbe non supportée : {curve_name}")
        return False
    
    p = params['p']
    a = params['a']
    G = params['G']
    n = params['n']
    
    # format DER ?
    if signature[0] != 0x30:
        print("Erreur : Format de signature ECDSA invalide (pas une séquence DER).")
        return False
    
    # composants r et s de la signature
    r_len = signature[3]
    r = int.from_bytes(signature[4:4 + r_len], 'big')
    s_len = signature[5 + r_len]
    s = int.from_bytes(signature[6 + r_len:6 + r_len + s_len], 'big')
    
    if debug:
        print(f"Débogage : r = {hex(r)}, s = {hex(s)}")
    
    # Calcule le hachage des données TBS
    hash_algo = cert.signature_hash_algorithm
    hasher = hashes.Hash(hash_algo)
    hasher.update(tbs)
    digest = hasher.finalize()
    h = int.from_bytes(digest, 'big') % n
    
    if debug:
        print(f"Débogage : h = {hex(h)}")
    
    # Calcule l'inverse modulaire de s
    s_inv = mod_inverse(s, n)
    if s_inv is None:
        print(f"Erreur : s = {hex(s)} n'a pas d'inverse modulo n = {hex(n)}")
        return False
    
    if debug:
        print(f"Débogage : s_inv = {hex(s_inv)}")
    
    # Calcule u1 et u2 pour la vérification ECDSA
    u1 = (h * s_inv) % n
    u2 = (r * s_inv) % n
    
    if debug:
        print(f"Débogage : u1 = {hex(u1)}, u2 = {hex(u2)}")
    
    # Récupère le point Q (clé publique de l'émetteur)
    Q = (public_key.public_numbers().x, public_key.public_numbers().y)
    
    if debug:
        print(f"Débogage : Q = ({hex(Q[0])}, {hex(Q[1])})")
    
    # Calcule P1 = u1 * G et P2 = u2 * Q
    P1 = point_mult(u1, G, p, a)
    if P1 is None:
        print("Erreur : P1 est None (point à l'infini).")
        return False
    
    if debug:
        print(f"Débogage : P1 = ({hex(P1[0])}, {hex(P1[1])})")
    
    P2 = point_mult(u2, Q, p, a)
    if P2 is None:
        print("Erreur : P2 est None (point à l'infini).")
        return False
    
    if debug:
        print(f"Débogage : P2 = ({hex(P2[0])}, {hex(P2[1])})")
    
    # P = P1 + P2
    P = point_add(P1, P2, p, a)
    if P is None:
        print("Erreur : P est None (point à l'infini).")
        return False
    
    if debug:
        print(f"Débogage : P = ({hex(P[0])}, {hex(P[1])})")
    
    if P[0] % n == r:
        print("Signature ECDSA valide (vérification manuelle).")
        return True
    else:
        print(f"Erreur : Signature ECDSA invalide (vérification manuelle).")
        if debug:
            print(f"P_x mod n = {hex(P[0] % n)}, r = {hex(r)}")
        return False

def verify_signature(cert, issuer, debug=False):
    algo_name = cert.signature_algorithm_oid._name
    print(f"Algorithme de signature : {algo_name}")
    if 'RSA' in algo_name:
        return manual_rsa_verify(cert, issuer)
    elif 'ECDSA' in algo_name.upper():
        return manual_ecdsa_verify(cert, issuer, debug=debug)
    else:
        print("Erreur : Algorithme de signature non supporté.")
        return False