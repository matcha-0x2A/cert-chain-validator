Mathieu C., ISEN
---

# CertChainValidator

Vérification de chaînes de certificats, aka _des outils Python pour valider des certificats X.509_.

## Installation

1. Clonez le dépôt : `git clone https://gitlab.com/mchambon/cert-chain-validator.git`
2. `cd cert-chain-calidator`
2. `python3 -m venv venv`
3. `source venv/bin/activate`
4. Installez les dépendances : `pip install -r requirements.txt`

## Description des répertoires et fichiers

* src/ : Contient le code source principal.
* docs/ : Contient le rapport au format Markdown.
* certificates/ : Contient des certificats de test.
* README.md : Instructions générales sur le projet.
* requirements.txt

## Realisation du projet

### 3.1 Validation d'un certificat d'autorité racine 

* Générer une clé privée :    
```openssl genrsa -out private.key 2048```

* Générer un certificat self-signed (avec ca.cnf) :   
```openssl req -new -x509 -key private.key -out cert.pem -days 365 -config ca.cnf```

* Générer le DER associé :   
```openssl x509 -in certificates/cert.pem -outform DER -out certificates/cert.der```

* Vérifier le certificat autosigné :    
```bash
python src/validate-cert.py --format PEM certificates/cert.pem

python src/validate-cert.py --format DER certificates/cert.der
```

* Certificats en erreur : 

> expired.badssl.com - Certificat expiré
> self-signed.badssl.com - Certificat autosigné non fiable
> invalid-expected-sct.badssl.com - Certificat avec SCT invalide (Transparency Logs)
> sha1-2016.badssl.com - Certificat signé avec SHA-1 (obsolète)
> no-common-name.badssl.com - Certificat sans Common Name (CN)
> wrong.host.badssl.com - Mauvais nom d'hôte
> untrusted-root.badssl.com - Racine non fiable
> revoked.badssl.com - Certificat révoqué
> extended-validation.badssl.com - Certificat EV mal configuré
> dh480.badssl.com - Clé faible (Diffie-Hellman 480 bits)

* Récupération des certifs en erreur : 
```bash
openssl s_client -connect expired.badssl.com:443 -showcerts < /dev/null \
2>/dev/null | openssl x509 -outform PEM > expired.pem
openssl s_client -connect self-signed.badssl.com:443 -showcerts < /dev/null \
2>/dev/null | openssl x509 -outform PEM > self-signed.pem
openssl s_client -connect invalid-expected-sct.badssl.com:443 -showcerts < /dev/null \
2>/dev/null | openssl x509 -outform PEM > invalid-sct.pem
openssl s_client -connect sha1-2016.badssl.com:443 -showcerts < /dev/null \
2>/dev/null | openssl x509 -outform PEM > sha1-2016.pem
openssl s_client -connect no-common-name.badssl.com:443 -showcerts < /dev/null \
2>/dev/null | openssl x509 -outform PEM > no-cn.pem
openssl s_client -connect wrong.host.badssl.com:443 -showcerts < /dev/null \
2>/dev/null | openssl x509 -outform PEM > wrong-host.pem
openssl s_client -connect untrusted-root.badssl.com:443 -showcerts < /dev/null \
2>/dev/null | openssl x509 -outform PEM > untrusted-root.pem
openssl s_client -connect revoked.badssl.com:443 -showcerts < /dev/null \
2>/dev/null | openssl x509 -outform PEM > revoked.pem
openssl s_client -connect extended-validation.badssl.com:443 -showcerts < /dev/null \
2>/dev/null | openssl x509 -outform PEM > ev.pem
openssl s_client -connect dh480.badssl.com:443 -showcerts < /dev/null \
2>/dev/null | openssl x509 -outform PEM > dh480.pem
```


**311. Lecture du fichier et création de l’objet X509Certificate :**    
Lire un fichier DER ou PEM et créer un objet java.security.cert.X509Certificate (ou équivalent en Python).

* Dans utils.py, la fonction load_certificate

**312. Extraction de la clé publique et vérification de la signature autosignée :**    
Extraire la clé publique et vérifier la signature avec X509Certificate.verify(PublicKey key) (ou équivalent manuel).

* Dans cert_checks.py, manual_rsa_verify et manual_ecdsa_verify extraient la clé publique et vérifient la signature : RSA, ECDSA
* Autosigné : Vérifié dans validate-cert-chain.py avec if cert.subject == cert.issuer.


**313. Affichage du sujet et de l’émetteur :**   
Afficher le sujet et l’émetteur du certificat.

* Dans check_basic_properties 

**314. Vérification de l’extension KeyUsage :**    
Vérifier que keyCertSign est présent pour une CA racine.

* Dans check_key_usage

**315. Vérification de la période de validité :**   
Vérifier si le certificat est valide à la date actuelle.

* Dans check_validity 

**316. Extraction de l’algorithme et de la signature, vérification manuelle :**   
Extraire l’algorithme et la signature, vérifier avec une API cryptographique (ou manuellement dans notre cas).

* Dans verify_signature, manual_rsa_verify, et manual_ecdsa_verify


### 3.2 Validation d'une chaîne de certificats

* Obtenir une chaine de certificats


```bash
./certificates/get-chain.sh www.google.fr certificates 
```

* Convertir un certificat PEM en DER

```bash
openssl x509 -in certificates/XXX.pem -outform DER -out certificates/XXX.der
```


#### [Cloudflare](cloudflare.com)

* Test algo ECDSA

```bash
python src/validate-cert-chain.py --format PEM certificates/GlobalSign_Root_CA.pem \
certificates/cloudflare.com_cert_3.pem certificates/cloudflare.com_cert_2.pem \
certificates/cloudflare.com_cert_1.pem

python src/validate-cert-chain.py --format PEM certificates/GlobalSign_Root_CA.pem \
certificates/cloudflare.com_cert_3.pem certificates/cloudflare.com_cert_2.pem \
certificates/cloudflare.com_cert_1.pem --debug

python src/validate-cert-chain.py --format DER certificates/GlobalSign_Root_CA.der \
certificates/cloudflare.com_cert_3.der certificates/cloudflare.com_cert_2.der \ 
certificates/cloudflare.com_cert_1.der
```

#### [TBS Certificates](https://www.tbs-certificates.co.uk)
```bash
python src/validate-cert-chain.py --format PEM certificates/usertrust_ecc.pem \
certificates/sectigo_intermediate_e35.pem certificates/tbs-certificats.pem 

python src/validate-cert-chain.py --format DER certificates/usertrust_ecc.der \
certificates/sectigo_intermediate_e35.der certificates/tbs-certificats.der

```

#### [Le monde](https://www.lemonde.fr)

* Test algo sha256WithRSAEncryptio

```bash
python src/validate-cert-chain.py --format PEM certificates/r3-globalsign.pem \
certificates/lemonde_cert_2.pem certificates/lemonde_cert_1.pem 
```
```bash
python src/validate-cert-chain.py --format DER certificates/r3-globalsign.der \
certificates/lemonde_cert_2.der certificates/lemonde_cert_1.der
```

#### [Amazon](https://www.amazon.fr)
```bash
python src/validate-cert-chain.py --format PEM certificates/amazon.fr_cert_4.pem \
certificates/amazon.fr_cert_3.pem certificates/amazon.fr_cert_2.pem \
certificates/amazon.fr_cert_1.pem
```

#### [Google](https://www.google.fr)
```bash
python src/validate-cert-chain.py --format PEM certificates/www.google.fr_cert_3.pem \
 certificates/www.google.fr_cert_2.pem certificates/www.google.fr_cert_1.pem
```


**321.  Validation récursive d’une chaîne de certificats:**   
Vérification des signatures et correspondance des sujets/émetteurs.

* validate-cert-chain.py valide chaque certificat dans la chaîne, vérifie la correspondance sujet/émetteur (sauf pour la racine non autosignée avec un avertissement), et appelle verify_signature pour chaque certificat.

**322. Vérification de signature RSA avec grands nombres :**   
Utiliser une API de calcul sur grands nombres (ex. java.math.BigInteger) au lieu d’une API de cryptographie.

* manual_rsa_verify, utilisation de pow(signature_int, e, n) pour décrypter la signature RSA avec des entiers Python (équivalent à BigInteger en Java), calculez le hachage TBS, et reconstruisez le padding PKCS#1 v1.5 manuellement. 
>Testé pour :
>sha1WithRSAEncryption (ex. GlobalSign Root CA).
>sha256WithRSAEncryption (ex. GTS Root R4, lemonde.fr).

**323. Vérification de signature ECDSA avec courbes elliptiques :**    
Utilisatations d'une bibliothèque de calcul sur courbes elliptiques (ex. org.bouncycastle.math.ec.ECPoint) en plus des grands nombres, au lieu d’une API de cryptographie.

* manual_ecdsa_verify, implémente les opérations sur courbes elliptiques :
Décodage DER de rrr
 et sss
.
Calcul de $s^{-1} \mod n$ $s^{-1} \mod n$
, u1u_1u_1
, u2u_2u_2
 avec des entiers Python (grands nombres).

Multiplication scalaire (point_mult) et addition de points (point_add) sur la courbe.

>Testé pour :
>ecdsa-with-SHA384 (ex. WE1, Sectigo Qualified Website Authentication CA E35).
>ecdsa-with-SHA256 (ex. cloudflare.com, tbs-certificats.com).

**324. Ajustement de  KeyUsage :**   
Vérifier selon le niveau (racine, intermédiaire, feuille).

* check_key_usage différencie les attentes pour chaque niveau.

**325. Vérification de BasicConstraints :**    
CA:TRUE pour racine/intermédiaires, CA:FALSE pour feuille.

* check_basic_constraints.

### 3.3. Vérification du status de révocation

**Approche**

* **Nouveau script** : `verify-revocation.py`, basé sur `validate-cert-chain.py`.
* **Ajout d’une vérification de révocation** après les autres validations.
* **Option `--revocation`** pour choisir entre CRL, OCSP, ou les deux - Valeurs possibles : `crl`, `ocsp`, ou `both` (défaut).

---

#### **Explications**

##### **Récupération CRL**
* **`fetch_crl`** : Télécharge une CRL depuis une URL extraite via l’extension `CRLDistributionPoints`.
  * Si la CRL est déjà dans le cache local (`crl_cache`), elle est chargée depuis le cache.
  * Si la CRL est expirée (basée sur `next_update`), une nouvelle version est téléchargée.
  * La CRL est sauvegardée dans le cache après téléchargement.

##### **Vérification CRL**
* **`check_crl_revocation`** : Vérifie si le numéro de série du certificat est dans la CRL.
  * Cherche dans la liste des certificats révoqués.
  * Si le numéro de série du certificat est trouvé, il est considéré comme révoqué.
  * Si la CRL est vide ou si le certificat n'est pas révoqué retourne `False`.

##### **Vérification OCSP**
* **`fetch_ocsp_status`** : Requête OCSP à l’URL extraite via `AuthorityInformationAccess`.
  * Génère une requête OCSP avec un nonce.
  * Envoie la requête au serveur OCSP et analyse la réponse.
  * Si le certificat est révoqué, retourne `True` sinon retourne `False`.

##### **Intégration**
* **`check_revocation`** : CRL et OCSP selon l’option `--revocation`.
  * Si `--revocation crl` : Vérification CRL.
  * Si `--revocation ocsp` : Vérification OCSP.
  * Si `--revocation both` (défaut) : Les deux.
  * Si l'une des méthodes indique que le certificat est révoqué, retourne `True`.

#### **Gestion du cache CRL**
* Un dossier de cache (`crl_cache`) est utilisé pour stocker les CRL téléchargées.
* Les CRL sont sauvegardées avec un nom de fichier basé sur l'URL encodée en base64.
* Avant de télécharger une CRL, vérification s'il existe une version valide dans le cache.

1. **Vérification CRL** :
   * Récupère l'URL de la CRL depuis l'extension `CRLDistributionPoints`.
   * Télécharge la CRL si elle n'est pas dans le cache ou si elle est expirée.
   * Vérifie si le certificat est révoqué en parcourant la liste des certificats révoqués.

2. **Vérification OCSP** :
   * Récupère l'URL OCSP depuis l'extension `AuthorityInformationAccess`.
   * Envoie une requête OCSP au serveur et analyse la réponse.
   * Détermine si le certificat est révoqué, non révoqué, ou si le statut est inconnu.

3. **Combinaison des résultats** :
   * Si `--revocation both` est utilisé, les deux vérifications sont effectuées.
   * Si l'une des méthodes indique une révocation, le certificat est considéré comme révoqué.



#### 3.3.1 CRL

##### Test Le Monde
```bash
python src/verify-revocation.py --format PEM certificates/r3-globalsign.pem \
certificates/lemonde_cert_2.pem certificates/lemonde_cert_1.pem --revocation crl

python src/verify-revocation.py --format DER certificates/r3-globalsign.der \
certificates/lemonde_cert_2.der certificates/lemonde_cert_1.der --revocation crl
```

**exemple réponse :**    
>URL de la CRL trouvée : http://crl.globalsign.com/ca/gsatlasr3dvtlsca2024q4.crl    
>CRL téléchargée et signature vérifiée avec succès.    
>Aucun certificat révoqué dans cette CRL.    
>Certificat <numéro> non révoqué.    
>--- Validation terminée ---    
>Chaîne valide et non révoquée.


##### Test chaine avec revocation

* Information 'revoked_cert_1.pem` :
```bash
openssl x509 -in certificates/revoked_cert_1.pem -text -noout | grep -A 5 "CRL Distribution\|OCSP"
```
>            OCSP - URI:http://e5.o.lencr.org
>            CA Issuers - URI:http://e5.i.lencr.org/
>            X509v3 Subject Alternative Name: 
>            DNS:revoked.badssl.com
>            X509v3 Certificate Policies: 
>            Policy: 2.23.140.1.2.1

* Verification en ligne de commande
```bash
./certificates/check-revoked.sh 
```                                          
>Vérification OCSP :   
>Response verify OK    
>certificates/revoked_cert_1.pem: revoked    
>	This Update: Feb 28 09:09:00 2025 GMT    
>	Next Update: Mar  7 09:08:58 2025 GMT    
>	Reason: keyCompromise    
>	Revocation Time: Feb 25 21:01:22 2025 GMT    
>Vérification CRL :   
>verify OK    


* Obtenir chaine avec revocation
```bash
openssl s_client -connect revoked.badssl.com:443 -showcerts < /dev/null \
2>/dev/null > revoked_chain.pem
./certificates/split_cert_chain.sh certificates/revoked_chain.pem certificates
```

* Execution script    
```bash
python src/verify-revocation.py --format PEM certificates/revoked_cert_2.pem \
certificates/revoked_cert_1.pem  --revocation crl                  
```

**exemple réponse :**   
>Erreur CRL : Extension CRL Distribution Points non trouvée.    
>Certificat 2 : Statut de révocation indéterminé.    
>--- Validation terminée ---    
>Chaîne invalide ou révoquée.   



#### 3.3.2 OCSP

* OCSP pour un certificat valide

```bash
python src/verify-revocation.py --format PEM certificates/r3-globalsign.pem \
certificates/lemonde_cert_2.pem certificates/lemonde_cert_1.pem --revocation ocsp
```
**exemple réponse :**    
>Réponse OCSP reçue : statut=OCSPResponseStatus.SUCCESSFUL   
>Certificat non révoqué.   
>Certificat <numéro> non révoqué.


* OCSP pour un certificat révoqué

```bash
python src/verify-revocation.py --format PEM certificates/revoked_cert_2.pem \
certificates/revoked_cert_1.pem  --revocation ocsp
```
**exemple réponse :**    
>Réponse OCSP reçue : statut=OCSPResponseStatus.UNAUTHORIZED   
>Erreur OCSP : statut OCSPResponseStatus.UNAUTHORIZED    
>Certificat <numéro> : Statut de révocation indéterminé.

#### 3.3.3 Cache CRL 

1. Créer un dossier de cache : stocker les CRL
2. Vérifier si la CRL est dans le cache : Avant de télécharger une CRL, on vérifie si elle existe déjà dans le cache.
3. Vérifier la validité de la CRL : Si la CRL est dans le cache, nous vérifions si elle est encore valide (date).
4. Télécharger la CRL si nécessaire : Si la CRL n'est pas dans le cache ou si elle est expirée.


### 3.4 Question bonus :

Si Le Monde veut intenter un procès à son fournisseur de certificat, quelles sont les lois qui s'appliquent et
quel tribunal est compétent ?

Règlement Bruxelles I bis (UE n° 1215/2012) :
* Règle générale (article 4) : Tribunal du domicile du défendeur (Belgique pour GlobalSign nv-sa).
* Exception (article 7(1)) : Tribunal du lieu d’exécution du contrat (Paris, France).
* Exception (article 7(2)) : Tribunal du lieu du dommage (Paris, France).

__*Clause contractuelle* :__ Le CPS de GlobalSign pourrait désigner un tribunal belge ou un arbitrage. Le CPS de GlobalSign indique souvent : *Loi applicable : Droit belge ou anglais (juridiction de GlobalSign nv-sa)*.

**Conclusion :** Tribunaux de Bruxelles ou arbitrage, selon les termes.