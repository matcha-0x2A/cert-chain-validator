Mathieu C., ISEN
---

# Rapport du projet : Vérification de chaînes de certificats X.509

Description technique et réponse aux questions du sujet dans `Readme.md` ou également disponible dans l'artefact `Readme.pdf`


## Introduction

Les chaînes de certificats X.509 sont au cœur de la sécurisation des communications en ligne, notamment via le protocole TLS (Transport Layer Security). Elles permettent d'établir une relation de confiance entre un client et un serveur en garantissant l'authenticité des certificats présentés. Une chaîne de certificats se compose généralement d’un certificat racine émis par une autorité de certification (CA) de confiance, de certificats intermédiaires, et d’un certificat final associé à l’entité à authentifier (par exemple, un serveur).

Pour assurer la fiabilité d’une chaîne de certificats, plusieurs vérifications sont nécessaires :

- **Authenticité** : Confirmer que le certificat provient d’une source légitime.
- **Intégrité** : Vérifier que le certificat n’a pas été modifié.
- **Validité temporelle** : S’assurer que le certificat est dans sa période de validité.
- **Usage approprié** : Contrôler que le certificat est utilisé pour les bonnes raisons (par exemple, signature de certificats ou authentification).
- **Révocation** : Vérifier que le certificat n’a pas été révoqué.

Ces étapes sont essentielles pour protéger les communications contre des attaques comme le "man-in-the-middle" et maintenir la confiance dans les systèmes numériques.

## Choix d’outils, de langage et de bibliothèques

Pour ce projet, j’ai opté pour **Python** comme langage de programmation en raison de sa simplicité, de sa lisibilité et de son écosystème riche en bibliothèques adaptées à la cryptographie. Python est largement utilisé dans le domaine de la sécurité, ce qui en fait un choix naturel.

La bibliothèque principale utilisée est **`cryptography`**, reconnue pour sa robustesse et sa facilité d’utilisation dans la manipulation des certificats X.509. Elle permet de charger, analyser et vérifier des certificats dans les formats DER et PEM, et prend en charge les algorithmes de signature comme RSA et ECDSA. J’ai également utilisé **`argparse`** pour gérer les arguments en ligne de commande, offrant ainsi une interface utilisateur simple et flexible.

## Étapes implémentées et tests effectués

Le programme inclut les fonctionnalités suivantes :

- **Chargement du certificat** : Lecture d’un certificat X.509 depuis un fichier PEM ou DER.
- **Vérification des propriétés de base** : Affichage du sujet et de l’émetteur, et détection des certificats auto-signés (typique des certificats racine).
- **Vérification de l’extension KeyUsage** : Contrôle de la présence de `keyCertSign` dans les certificats racine, indispensable pour signer d’autres certificats.
- **Vérification de la période de validité** : Comparaison de la date actuelle avec les dates de début et de fin de validité.
- **Vérification de la signature** : Validation de la signature du certificat à l’aide de la clé publique, avec support pour RSA et ECDSA.

### Tests réalisés

- **Certificat valide** : Test avec un certificat racine valide (ex. extrait de `tbs-certificates.co.uk`). Résultat : signature valide, `keyCertSign` présent, période de validité correcte.
- **Certificat invalide** : Test avec un certificat modifié manuellement. Résultat : signature détectée comme invalide.
- **Certificat expiré** : Test avec un certificat hors période de validité. Résultat : signalement de l’expiration.

Les tests confirment que le programme détecte correctement les certificats valides et invalides.

## Choix techniques et structure du programme

Le code est organisé de manière modulaire avec des fonctions spécifiques pour chaque tâche :

- **`parse_arguments`** : Gestion des arguments (format, chemin du fichier).
- **`load_certificate`** : Chargement du certificat selon le format.
- **`check_basic_properties`** : Analyse des propriétés de base (sujet, émetteur, auto-signature).
- **`check_key_usage`** : Vérification de `KeyUsage`.
- **`check_validity`** : Contrôle de la validité temporelle.
- **`verify_signature`** : Validation de la signature.

Cette structure améliore la lisibilité et facilite les futures extensions. Des mécanismes de gestion d’exceptions sont en place pour gérer les erreurs comme les fichiers corrompus.

## Difficultés rencontrées

- **Formats de certificats** : Comprendre les différences entre PEM et DER a nécessité une étude approfondie, résolue grâce à la documentation de `cryptography`.
- **Algorithmes de signature** : Identifier et vérifier correctement les signatures RSA et ECDSA a demandé une configuration précise des paramètres, surmontée en consultant des ressources en ligne.

## Améliorations possibles

Voici quelques pistes pour enrichir le projet :

- **Validation de chaînes complètes** : Vérifier les liens entre certificats dans une chaîne.
- **Extensions supplémentaires** : Contrôler `BasicConstraints` et ajouter la vérification d'autres extensions critiques comme `ExtendedKeyUsage`.


## Ressources utilisées

- [Documentation `cryptography`](https://cryptography.io)
- [Real Python](https://realpython.com) pour des tutoriels sur X.509
- [Stack Overflow](https://stackoverflow.com) pour des solutions spécifiques
- Standards X.509 et TLS pour les concepts théoriques