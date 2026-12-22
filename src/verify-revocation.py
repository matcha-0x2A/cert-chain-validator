import argparse
import sys
import requests
import base64
import os
import datetime
from urllib.parse import urljoin
from cryptography import x509
from cryptography.x509 import ocsp
from cryptography.hazmat.primitives import serialization, hashes
from cryptography.hazmat.primitives.asymmetric import rsa, ec, padding
from cryptography.x509.oid import ExtensionOID, AuthorityInformationAccessOID
from utils import load_certificate
from cert_checks import (check_basic_properties, check_key_usage, check_basic_constraints,
                         check_validity, check_signature_algorithm, verify_signature)


# Dossier de cache pour les CRL
CRL_CACHE_DIR = "crl_cache"
os.makedirs(CRL_CACHE_DIR, exist_ok=True)  # Crée le dossier s'il n'existe pas

def get_crl_url(cert):
    """Récupère l'URL de la CRL depuis l'extension CRL Distribution Points."""
    try:
        crl_dps = cert.extensions.get_extension_for_oid(ExtensionOID.CRL_DISTRIBUTION_POINTS).value
        for dp in crl_dps:
            for uri in dp.full_name:
                if uri.value.startswith("http"):
                    return uri.value
        raise Exception("Aucune URL de CRL trouvée dans l'extension CRL Distribution Points.")
    except x509.ExtensionNotFound:
        raise Exception("Extension CRL Distribution Points non trouvée.")

def download_and_verify_crl_without_cache(crl_url, issuer_cert):
    """Télécharge et vérifie la signature de la CRL."""
    try:
        # Télécharger la CRL
        response = requests.get(crl_url, timeout=10)
        response.raise_for_status()
        crl_data = response.content

        # Charger la CRL
        crl = x509.load_der_x509_crl(crl_data)

        # Vérifier la signature de la CRL avec la clé publique de l'émetteur
        public_key = issuer_cert.public_key()
        if isinstance(public_key, rsa.RSAPublicKey):
            public_key.verify(
                crl.signature,
                crl.tbs_certlist_bytes,
                padding.PKCS1v15(),
                crl.signature_hash_algorithm,
            )
        elif isinstance(public_key, ec.EllipticCurvePublicKey):
            public_key.verify(
                crl.signature,
                crl.tbs_certlist_bytes,
                ec.ECDSA(crl.signature_hash_algorithm),
            )
        else:
            raise Exception("Type de clé publique non supporté pour la vérification de la CRL.")

        print("CRL téléchargée et signature vérifiée avec succès.")
        return crl
    except requests.RequestException as e:
        print(f"Erreur lors du téléchargement de la CRL : {e}")
        return None
    except Exception as e:
        print(f"Erreur lors de la vérification de la CRL : {e}")
        return None
    
def download_and_verify_crl(crl_url, issuer_cert):
    """Télécharge et vérifie la signature de la CRL, avec gestion du cache."""
    try:
        # Nom du fichier de cache basé sur l'URL de la CRL
        cache_filename = os.path.join(CRL_CACHE_DIR, base64.urlsafe_b64encode(crl_url.encode()).decode() + ".crl")

        # Vérifier si la CRL est déjà dans le cache
        if os.path.exists(cache_filename):
            print(f"CRL trouvée dans le cache : {cache_filename}")
            with open(cache_filename, "rb") as f:
                crl_data = f.read()
            crl = x509.load_der_x509_crl(crl_data)

            # Vérifier si la CRL est encore valide
            if crl.next_update and crl.next_update < datetime.datetime.now():
                print("CRL expirée, téléchargement d'une nouvelle version.")
            else:
                print("CRL valide dans le cache.")
                return crl

        # Télécharger la CRL si elle n'est pas dans le cache ou si elle est expirée
        print(f"Téléchargement de la CRL depuis : {crl_url}")
        response = requests.get(crl_url, timeout=10)
        response.raise_for_status()
        crl_data = response.content

        # Charger la CRL
        crl = x509.load_der_x509_crl(crl_data)

        # Vérifier la signature de la CRL avec la clé publique de l'émetteur
        public_key = issuer_cert.public_key()
        if isinstance(public_key, rsa.RSAPublicKey):
            public_key.verify(
                crl.signature,
                crl.tbs_certlist_bytes,
                padding.PKCS1v15(),
                crl.signature_hash_algorithm,
            )
        elif isinstance(public_key, ec.EllipticCurvePublicKey):
            public_key.verify(
                crl.signature,
                crl.tbs_certlist_bytes,
                ec.ECDSA(crl.signature_hash_algorithm),
            )
        else:
            raise Exception("Type de clé publique non supporté pour la vérification de la CRL.")

        # Sauvegarder la CRL dans le cache
        with open(cache_filename, "wb") as f:
            f.write(crl_data)
        print(f"CRL téléchargée et sauvegardée dans le cache : {cache_filename}")

        return crl
    except requests.RequestException as e:
        print(f"Erreur lors du téléchargement de la CRL : {e}")
        return None
    except Exception as e:
        print(f"Erreur lors de la vérification de la CRL : {e}")
        return None

def check_revocation_via_crl(cert, crl):
    """Vérifie si le certificat est révoqué via la CRL."""
    try:
        # Accéder aux certificats révoqués via l'attribut revoked_certificates
        if hasattr(crl, 'revoked_certificates'):
            revoked_certs = crl.revoked_certificates
        else:
            # Si l'attribut n'existe pas, essayer d'accéder aux certificats révoqués via une autre méthode
            revoked_certs = crl.get_revoked_certificates() if hasattr(crl, 'get_revoked_certificates') else None

        if revoked_certs is None:
            print("Aucun certificat révoqué dans cette CRL.")
            return False

        # Parcourir les certificats révoqués
        for revoked_cert in revoked_certs:
            if revoked_cert.serial_number == cert.serial_number:
                print(f"Certificat révoqué : serial={hex(cert.serial_number)}, date={revoked_cert.revocation_date}, raison={revoked_cert.revocation_reason}")
                return True

        print("Certificat non révoqué selon la CRL.")
        return False
    except Exception as e:
        print(f"Erreur lors de la vérification de la CRL : {e}")
        return None

def get_ocsp_server(cert):
    """Récupère l’URL OCSP depuis l’extension AIA."""
    try:
        aia = cert.extensions.get_extension_for_oid(ExtensionOID.AUTHORITY_INFORMATION_ACCESS).value
        ocsps = [ia for ia in aia if ia.access_method == AuthorityInformationAccessOID.OCSP]
        if not ocsps:
            raise Exception("Aucune entrée OCSP dans AIA.")
        return ocsps[0].access_location.value  # Utiliser HTTP comme fourni
    except x509.ExtensionNotFound:
        raise Exception("Extension AIA non trouvée.")

def fetch_ocsp_status(cert, issuer, ocsp_url):
    """Vérifie le statut de révocation via OCSP avec une requête GET Base64 et nonce."""
    try:
        # Générer un nonce aléatoire (16 octets)
        nonce = hashes.Hash(hashes.SHA256()).finalize()[:16]
        builder = ocsp.OCSPRequestBuilder()
        builder = builder.add_certificate(cert, issuer, hashes.SHA256())
        builder = builder.add_extension(x509.OCSPNonce(nonce), critical=False)
        ocsp_request = builder.build()
        ocsp_data = ocsp_request.public_bytes(serialization.Encoding.DER)
        ocsp_data_b64 = base64.b64encode(ocsp_data).decode('ascii')
        
        request_url = urljoin(ocsp_url + '/', ocsp_data_b64)
        print(f"Envoi de la requête OCSP à {request_url}")

        headers = {
            "Content-Type": "application/ocsp-request",
            "Accept": "application/ocsp-response",
            "User-Agent": "Mozilla/5.0 (compatible; cert-chain-validator/0.7)"
        }
        # Augmenter le timeout à 60s pour éviter les problèmes réseau
        response = requests.get(request_url, headers=headers, timeout=60)
        response.raise_for_status()

        ocsp_response = ocsp.load_der_ocsp_response(response.content)
        print(f"Réponse OCSP reçue : statut={ocsp_response.response_status}")

        if ocsp_response.response_status != ocsp.OCSPResponseStatus.SUCCESSFUL:
            print(f"Erreur OCSP : statut {ocsp_response.response_status}")
            return None

        if ocsp_response.certificate_status == ocsp.OCSPCertStatus.REVOKED:
            print(f"Certificat révoqué : serial={hex(cert.serial_number)}, date={ocsp_response.revocation_time_utc}, raison={ocsp_response.revocation_reason}")
            return True
        elif ocsp_response.certificate_status == ocsp.OCSPCertStatus.GOOD:
            print("Certificat non révoqué.")
            return False
        else:
            print("Statut OCSP inconnu.")
            return None
    except requests.RequestException as e:
        print(f"Erreur HTTP : {e}")
        return None
    except Exception as e:
        print(f"Erreur inattendue : {e}")
        return None

def check_revocation(cert, issuer, method="both"):
    """
    Vérifie le statut de révocation d'un certificat en utilisant OCSP, CRL, ou les deux.
    :param cert: Le certificat à vérifier.
    :param issuer: Le certificat de l'émetteur (CA).
    :param method: La méthode de vérification ("ocsp", "crl", ou "both").
    :return: True si le certificat est révoqué, False sinon, None en cas d'erreur.
    """
    if method not in ["ocsp", "crl", "both"]:
        raise ValueError("Méthode de vérification invalide. Choisissez 'ocsp', 'crl', ou 'both'.")

    if method == "ocsp" or method == "both":
        try:
            ocsp_url = get_ocsp_server(cert)
            print(f"URL OCSP trouvée : {ocsp_url}")
            ocsp_status = fetch_ocsp_status(cert, issuer, ocsp_url)
            if ocsp_status is True:
                return True  # Certificat révoqué
            elif ocsp_status is None and method == "ocsp":
                return None  # Erreur OCSP
        except Exception as e:
            print(f"Erreur OCSP : {e}")
            if method == "ocsp":
                return None

    if method == "crl" or method == "both":
        try:
            crl_url = get_crl_url(cert)
            print(f"URL de la CRL trouvée : {crl_url}")
            crl = download_and_verify_crl(crl_url, issuer)
            if crl is None:
                print("Erreur : Impossible de télécharger ou vérifier la CRL.")
                return None
            else:
                return check_revocation_via_crl(cert, crl)
        except Exception as e:
            print(f"Erreur CRL : {e}")
            return None
    return None

def validate_certificate_chain(file_paths, format_type, debug=False, revocation_method="both"):
    certificates = [load_certificate(path, format_type) for path in file_paths]
    print("\n--- Validation de la chaîne de certificats ---")
    
    is_valid = True
    
    for i, cert in enumerate(certificates):
        print(f"\nCertificat {i + 1}/{len(certificates)} :")
        is_root = (i == 0)
        is_leaf = (i == len(certificates) - 1)
        
        if not check_basic_properties(cert, is_root=is_root):
            is_valid = False
        
        if not check_key_usage(cert, is_root=is_root, is_leaf=is_leaf):
            is_valid = False
        
        if not check_basic_constraints(cert, is_root=is_root, is_leaf=is_leaf):
            is_valid = False
        
        if not check_validity(cert):
            is_valid = False
        
        if not check_signature_algorithm(cert):
            is_valid = False
        
        if is_root:
            if cert.subject == cert.issuer:
                if not verify_signature(cert, cert, debug=debug):
                    is_valid = False
            else:
                print("Attention : Racine non autosignée, signature non vérifiée.")
        else:
            issuer = certificates[i - 1]
            if cert.issuer != issuer.subject:
                print("Erreur : L'émetteur ne correspond pas au sujet du certificat précédent.")
                is_valid = False
            if not verify_signature(cert, issuer, debug=debug):
                is_valid = False
        
        if not is_root:
            issuer = certificates[i - 1] if i > 0 else cert
            revocation_status = check_revocation(cert, issuer, method=revocation_method)
            if revocation_status is True:
                print(f"Certificat {i + 1} révoqué !")
                is_valid = False
            elif revocation_status is None:
                print(f"Certificat {i + 1} : Statut de révocation indéterminé.")
                is_valid = False
            else:
                print(f"Certificat {i + 1} non révoqué.")
    
    print("--- Validation terminée ---")
    return is_valid

def main():
    parser = argparse.ArgumentParser(description="Valide une chaîne de certificats X.509 avec vérification de révocation.")
    parser.add_argument("--format", choices=["PEM", "DER"], required=True, help="Format des certificats (PEM ou DER)")
    parser.add_argument("--debug", action="store_true", help="Active les messages de débogage pour ECDSA")
    parser.add_argument("--revocation", choices=["ocsp", "crl", "both"], default="both", help="Méthode de vérification")
    parser.add_argument("files", nargs="+", help="Chemins vers les fichiers de certificats (racine à feuille)")
    args = parser.parse_args()
    
    if len(args.files) < 2:
        print("Erreur : Fournissez au moins deux certificats pour valider une chaîne.")
        sys.exit(1)
    
    if validate_certificate_chain(args.files, args.format, debug=args.debug, revocation_method=args.revocation):
        print("Chaîne valide et non révoquée.")
    else:
        print("Chaîne invalide ou révoquée.")

if __name__ == "__main__":
    main()