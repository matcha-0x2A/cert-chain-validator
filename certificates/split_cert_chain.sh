#!/bin/bash

# Vérifie que le fichier d'entrée existe
INPUT_FILE=$1
if [ ! -f "$INPUT_FILE" ]; then
    echo "Erreur : Le fichier $INPUT_FILE n'existe pas."
    exit 1
fi

# Initialise les compteurs et fichiers temporaires
COUNT=0
TEMP_FILE="temp_cert_$$.pem"

# Lit le fichier ligne par ligne
while IFS= read -r line; do
    # Début d'un certificat
    if [[ "$line" == "-----BEGIN CERTIFICATE-----" ]]; then
        echo "$line" > "$TEMP_FILE"
    # Fin d'un certificat
    elif [[ "$line" == "-----END CERTIFICATE-----" ]]; then
        echo "$line" >> "$TEMP_FILE"
        COUNT=$((COUNT + 1))
        # Assigne le certificat au fichier numéroté
        OUTPUT_FILE="$2/revoked_cert_$COUNT.pem"
        mv "$TEMP_FILE" "$OUTPUT_FILE"
        echo "Certificat $COUNT extrait dans $OUTPUT_FILE"
    # Ligne intermédiaire
    else
        echo "$line" >> "$TEMP_FILE"
    fi
done < "$INPUT_FILE"

# Nettoyage si le fichier temporaire existe encore
if [ -f "$TEMP_FILE" ]; then
    rm "$TEMP_FILE"
fi

# Vérifie le nombre de certificats trouvés
if [ $COUNT -eq 0 ]; then
    echo "Aucun certificat trouvé dans $INPUT_FILE."
elif [ $COUNT -lt 3 ]; then
    echo "Attention : Moins de 3 certificats trouvés ($COUNT)."
elif [ $COUNT -gt 3 ]; then
    echo "Attention : Plus de 3 certificats trouvés, tous ont été numérotés."
else
    echo "Extraction terminée avec succès : $COUNT certificats séparés."
fi
