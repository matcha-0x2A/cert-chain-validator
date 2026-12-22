# src/utils.py
from cryptography import x509

def load_certificate(file_path, format_type):
    """Charge un certificat X.509 à partir d'un fichier."""
    try:
        with open(file_path, "rb") as f:
            cert_data = f.read()
        if format_type == "PEM":
            return x509.load_pem_x509_certificate(cert_data)
        elif format_type == "DER":
            return x509.load_der_x509_certificate(cert_data)
    except Exception as e:
        raise ValueError(f"Erreur lors du chargement du certificat : {e}")