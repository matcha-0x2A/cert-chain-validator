import sys
import requests
import base64
from urllib.parse import urljoin
from cryptography import x509
from cryptography.x509 import ocsp
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.hashes import SHA256
from cryptography.x509.oid import ExtensionOID, AuthorityInformationAccessOID

def load_certificate(file_path, format_type):
    """Charge un certificat depuis un fichier."""
    try:
        with open(file_path, "rb") as f:
            cert_data = f.read()
        if format_type == "PEM":
            return x509.load_pem_x509_certificate(cert_data)
        elif format_type == "DER":
            return x509.load_der_x509_certificate(cert_data)
    except Exception as e:
        raise ValueError(f"Erreur lors du chargement du certificat : {e}")

def get_ocsp_server(cert):
    """Récupère l’URL OCSP depuis l’extension AIA."""
    try:
        aia = cert.extensions.get_extension_for_oid(ExtensionOID.AUTHORITY_INFORMATION_ACCESS).value
        ocsps = [ia for ia in aia if ia.access_method == AuthorityInformationAccessOID.OCSP]
        if not ocsps:
            raise Exception("Aucune entrée OCSP dans AIA.")
        return ocsps[0].access_location.value
    except x509.ExtensionNotFound:
        raise Exception("Extension AIA non trouvée.")

def get_issuer_url(cert):
    """Récupère l’URL de l’émetteur depuis l’extension AIA."""
    try:
        aia = cert.extensions.get_extension_for_oid(ExtensionOID.AUTHORITY_INFORMATION_ACCESS).value
        issuers = [ia for ia in aia if ia.access_method == AuthorityInformationAccessOID.CA_ISSUERS]
        if not issuers:
            raise Exception("Aucune entrée émetteur dans AIA.")
        return issuers[0].access_location.value
    except x509.ExtensionNotFound:
        raise Exception("Extension AIA non trouvée.")

def fetch_ocsp_status(cert, issuer, ocsp_url):
    """Vérifie le statut de révocation via OCSP avec une requête GET Base64."""
    try:
        builder = ocsp.OCSPRequestBuilder()
        builder = builder.add_certificate(cert, issuer, SHA256())
        ocsp_request = builder.build()
        ocsp_data = ocsp_request.public_bytes(serialization.Encoding.DER)
        ocsp_data_b64 = base64.b64encode(ocsp_data).decode('ascii')

        request_url = urljoin(ocsp_url + '/', ocsp_data_b64)
        print(f"Envoi de la requête OCSP à {request_url}")

        response = requests.get(request_url, timeout=10)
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

def check_certificate_revocation(cert_file, issuer_file, format_type="PEM"):
    cert = load_certificate(cert_file, format_type)
    issuer = load_certificate(issuer_file, format_type)

    print(f"Certificat : {cert.subject.rfc4514_string()}")
    print(f"Émetteur : {issuer.subject.rfc4514_string()}")

    ocsp_url = get_ocsp_server(cert)
    print(f"URL OCSP trouvée : {ocsp_url}")

    is_revoked = fetch_ocsp_status(cert, issuer, ocsp_url)
    if is_revoked is True:
        print("Le certificat est révoqué.")
        return True
    elif is_revoked is False:
        print("Le certificat n’est pas révoqué.")
        return False
    else:
        print("Statut de révocation indéterminé.")
        return False

def main():
    if len(sys.argv) != 4:
        print("Usage: python check-cert-revocation.py <format:PEM|DER> <cert_file> <issuer_file>")
        sys.exit(1)

    format_type = sys.argv[1].upper()
    cert_file = sys.argv[2]
    issuer_file = sys.argv[3]

    if format_type not in ["PEM", "DER"]:
        print("Format doit être PEM ou DER.")
        sys.exit(1)

    is_revoked = check_certificate_revocation(cert_file, issuer_file, format_type)
    sys.exit(0 if not is_revoked else 1)

if __name__ == "__main__":
    main()