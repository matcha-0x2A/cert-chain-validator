import argparse
from cryptography import x509
from utils import load_certificate
from cert_checks import (check_basic_properties, check_key_usage, check_validity,
                         check_signature_algorithm, check_sct, verify_signature,
                         manual_rsa_verify, manual_ecdsa_verify)

def validate_root_ca(cert):
    """Valide un certificat racine autosigné avec gestion des erreurs badssl."""
    print("\n--- Validation du certificat racine ---")
    
    is_valid = True
    
    # Vérifications de base (autosigné + CN)
    if not check_basic_properties(cert):
        is_valid = False
    
    # Vérification de l'extension KeyUsage
    if not check_key_usage(cert):
        is_valid = False
    
    # Vérification de la période de validité
    if not check_validity(cert):
        is_valid = False
    
    # Vérification de l'algorithme de signature (SHA-1 obsolète)
    if not check_signature_algorithm(cert):
        is_valid = False
    
    # Vérification des SCT (Certificate Transparency)
    if not check_sct(cert):
        is_valid = False
    
    # Affichage de l'algorithme de signature et de la signature
    print(f"Algorithme de signature : {cert.signature_algorithm_oid._name}")
    print(f"Signature : {cert.signature.hex()}")
    
    # Vérification manuelle selon l'algorithme (avant la standard)
    algo_name = cert.signature_algorithm_oid._name
    if algo_name == 'sha256WithRSAEncryption':
        if not manual_rsa_verify(cert):
            is_valid = False
    elif algo_name == 'ecdsa-with-SHA256':
        if not manual_ecdsa_verify(cert):
            is_valid = False
    else:
        print("Algorithme de signature non supporté pour la vérification manuelle.")
        is_valid = False
    
    # Vérification standard avec cryptography (après la manuelle)
    if not verify_signature(cert):
        is_valid = False
    
    print("--- Validation terminée ---")
    return is_valid

def main():
    """Point d'entrée principal pour valider un certificat racine."""
    parser = argparse.ArgumentParser(description="Valide un certificat racine X.509 autosigné.")
    parser.add_argument("--format", choices=["PEM", "DER"], required=True,
                        help="Format du certificat (PEM ou DER)")
    parser.add_argument("cert_file", help="Chemin vers le fichier du certificat racine")
    args = parser.parse_args()
    
    cert = load_certificate(args.cert_file, args.format)
    if validate_root_ca(cert):
        print("\nRésultat final : Le certificat racine est valide.")
    else:
        print("\nRésultat final : Le certificat racine est invalide.")

if __name__ == "__main__":
    main()