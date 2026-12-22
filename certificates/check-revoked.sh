#!/bin/bash

# Fichiers
ROOT="certificates/isrgrootx1.pem"
INTER="certificates/revoked_cert_2.pem"
LEAF="certificates/revoked_cert_1.pem"
OCSP_URL="http://e5.o.lencr.org"
CRL_URL="http://x1.c.lencr.org/"

# Vérification OCSP
echo "Vérification OCSP :"
openssl ocsp -issuer "$INTER" -cert "$LEAF" -url "$OCSP_URL" -CAfile "$ROOT" -no_nonce

# Vérification CRL
echo "Vérification CRL :"
wget -q "$CRL_URL" -O crl.der
SERIAL=$(openssl x509 -in "$LEAF" -serial -noout | cut -d= -f2)
openssl crl -inform DER -in crl.der -CAfile "$ROOT" -noout -text | grep -A 1 "Serial Number: $SERIAL"
rm crl.der