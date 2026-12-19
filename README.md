# Analyseur de logs

Petit projet personnel en C pour apprendre à lire des journaux, repérer des événements SSH/Windows et compter les échecs par adresse IP.

> **Projet pédagogique uniquement.** Je suis encore en apprentissage et ce programme est un exercice personnel, pas un outil de sécurité prêt à l’emploi. Il ne doit pas être utilisé en production ni pour protéger un système réel. Il ne bloque aucune adresse IP et ne remplace pas un outil comme Fail2ban.

## Ce que le programme fait

- `fail2ban.exe` lit le fichier `auth.log` présent dans le répertoire courant.
- Il reconnaît certaines lignes SSH contenant `Failed password` ou `Accepted password`, ainsi que les événements Windows `EventID=4625` (échec de connexion).
- Il affiche les événements reconnus et compte les échecs et les succès par adresse IP.
- Il trie les adresses selon leur nombre d’échecs et signale celles qui atteignent le seuil choisi.
- `reseau.exe` est un exercice séparé : il reçoit des lignes en TCP sur le port `5140` et les ajoute à `auth.log`.

L’analyse est volontairement simple et ne couvre pas tous les formats de journaux.

## Prérequis

- Windows
- GCC (par exemple via MinGW-w64), accessible depuis le terminal

## Compilation

Depuis le répertoire du projet, compiler l’analyseur :

```powershell
gcc .\main.c .\fail2ban.c -o .\fail2ban.exe
```

Compiler le petit serveur TCP :

```powershell
gcc .\reseau.c -o .\reseau.exe -lws2_32
```

## Utilisation de l’analyseur

L’analyseur cherche `auth.log` dans le répertoire courant. Depuis le répertoire du projet :

```powershell
.\fail2ban.exe 3
```

`3` est le seuil d’échecs à afficher. Remplace-le par le seuil souhaité (entier positif ou nul).

## Utilisation du récepteur TCP (facultatif)

```powershell
.\reseau.exe
```

Le programme reste en attente et ajoute les lignes reçues à `auth.log`. Pour consulter les dernières lignes dans un autre terminal :

```powershell
Get-Content .\auth.log -Tail 20
```

Pour suivre les nouvelles lignes en direct :

```powershell
Get-Content .\auth.log -Wait -Tail 20
```

> **Prudence :** le récepteur écoute sur toutes les interfaces réseau (`0.0.0.0`) et le flux TCP n’est ni authentifié ni chiffré. Ne l’expose pas à un réseau public ou à un réseau de production. Utilise uniquement des données de test et un environnement personnel isolé.

## Limites et précautions

- Le seuil ne déclenche aucune action : le programme affiche seulement un message.
- Le récepteur TCP et l’analyseur sont des exercices distincts ; le récepteur ne lance pas l’analyseur automatiquement.
- Les formats de logs, les adresses et les champs extraits ne sont pas validés comme ils le seraient dans un outil robuste.
- N’utilise pas de journaux contenant des informations personnelles ou sensibles sans autorisation. Préfère un fichier de test.

Ce projet sert à pratiquer le langage C, la lecture de fichiers, l’analyse de texte, les tableaux dynamiques, le tri et les sockets Windows.
