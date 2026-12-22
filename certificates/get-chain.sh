#!/bin/bash

# Nom du domaine à interroger
DOMAIN=$1
PORT=443
OUTPUT_DIR=$2

# Créer le répertoire de sortie s'il n'existe pas
mkdir -p "$OUTPUT_DIR"

# Fichier temporaire pour stocker la sortie d'openssl
TEMP_FILE="/tmp/cert_chain_$$.txt"

# Exécuter openssl et capturer la sortie
echo "Extraction des certificats pour $DOMAIN..."
openssl s_client -connect "$DOMAIN:$PORT" -showcerts < /dev/null > "$TEMP_FILE" 2>/dev/null

# Vérifier si la commande a réussi
if [ $? -ne 0 ]; then
    echo "Erreur : impossible de se connecter à $DOMAIN:$PORT."
    rm -f "$TEMP_FILE"
    exit 1
fi

# Compteur pour numéroter les certificats
COUNT=0

# Lire le fichier temporaire ligne par ligne
while IFS= read -r line; do
    # Début d'un certificat
    if [[ "$line" =~ "-----BEGIN CERTIFICATE-----" ]]; then
        ((COUNT++))
        CERT_FILE="$OUTPUT_DIR/$1_cert_${COUNT}.pem"
        echo "Écriture du certificat $COUNT dans $CERT_FILE..."
        echo "$line" > "$CERT_FILE"
    # Fin d'un certificat ou autre ligne
    elif [[ -n "$CERT_FILE" ]]; then
        echo "$line" >> "$CERT_FILE"
        if [[ "$line" =~ "-----END CERTIFICATE-----" ]]; then
            unset CERT_FILE
        fi
    fi
done < "$TEMP_FILE"

# Nettoyer le fichier temporaire
rm -f "$TEMP_FILE"

# Afficher les certificats extraits avec leurs sujets et émetteurs
echo -e "\nCertificats extraits :"
for cert in "$OUTPUT_DIR"/$1_cert_*.pem; do
    if [ -f "$cert" ]; then
        echo -e "\n$cert :"
        openssl x509 -in "$cert" -noout -subject -issuer
    fi
done

echo -e "\nTerminé ! Les certificats sont dans \"$OUTPUT_DIR\"."
