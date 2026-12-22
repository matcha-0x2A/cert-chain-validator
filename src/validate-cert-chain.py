import argparse
import sys
from utils import load_certificate
from cert_checks import (check_basic_properties, check_key_usage, check_basic_constraints,
                         check_validity, check_signature_algorithm, verify_signature)

def validate_certificate_chain(file_paths, format_type, debug=False):
    """Valide une chaîne de certificats X.509 de la racine à la feuille."""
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
                print("Attention : Racine non autosignée, signature non vérifiée (chaîne incomplète).")
        else:
            issuer = certificates[i - 1]
            if cert.issuer != issuer.subject:
                print("Erreur : L'émetteur ne correspond pas au sujet du certificat précédent.")
                is_valid = False
            if not verify_signature(cert, issuer, debug=debug):
                is_valid = False
    
    print("--- Validation terminée ---")
    return is_valid

def main():
    """Point d'entrée principal du programme."""
    parser = argparse.ArgumentParser(description="Valide une chaîne de certificats X.509.")
    parser.add_argument("--format", choices=["PEM", "DER"], required=True,
                        help="Format des certificats (PEM ou DER)")
    parser.add_argument("--debug", action="store_true",
                        help="Active les messages de débogage pour ECDSA")
    parser.add_argument("files", nargs="+", help="Chemins vers les fichiers de certificats (racine à feuille)")
    args = parser.parse_args()
    
    if len(args.files) < 2:
        print("Erreur : Fournissez au moins deux certificats pour valider une chaîne.")
        sys.exit(1)
    
    if validate_certificate_chain(args.files, args.format, debug=args.debug):
        print("Chaîne valide.")
    else:
        print("Chaîne invalide.")

if __name__ == "__main__":
    main()