# MAVTrap — Projet propre (reprise depuis zero)

Detection proactive des attaques MAVLink par couplage honeypot instrumente
et analyse comportementale du trafic UAV.

## Arborescence

```
mavtrap/
├── config.py            # source unique de verite (chemins, ports, protocole)
├── honeypot/            # honeypot MAVLink instrumente (etapes a venir)
├── attacks/             # generateurs d'attaques parametrables (a venir)
├── traffic/             # generateur de trafic legitime + client (a venir)
├── features/            # extraction des caracteristiques (a venir)
├── scripts/             # scripts de controle et d'audit
│   └── check_step0.py   # verification de l'environnement (etape 0)
├── models/              # modeles entraines (.joblib)
├── data/
│   ├── logs/            # journaux bruts captures
│   │   └── clean/       # journaux verifies
│   └── datasets/        # datasets de caracteristiques (.csv)
├── results/
│   └── reports/         # rapports CSV/JSON
└── figures/             # figures pour le Chapitre 4
```

## Protocole experimental gele

| Parametre              | Valeur                                   |
|------------------------|------------------------------------------|
| Fenetre temporelle     | 2 s, recouvrement 50 % (pas = 1 s)       |
| Min. messages/fenetre  | 5                                        |
| Types suivis           | TOP 10 + compartiment « autres »         |
| Classes                | legitimate, dos, injection, spoofing, replay |
| Runs par classe (cible)| 10, a parametres varies                  |
| Validation             | leave-one-run-out (moyenne ± ecart-type) |
| SMOTE                  | sur le train uniquement                  |

Ces valeurs sont definies une seule fois dans `config.py`. Aucun autre
script ne doit les redefinir.

## Architecture reseau

```
SITL (vrai drone simule, tcp:127.0.0.1:5762)
        │   moteur de realisme, invisible a l'attaquant
        ▼
honeypot (faux drone, tcp:127.0.0.1:14560)
        ▲
        │   ce que voient les clients
client legitime  /  script d'attaque
```

Ordre de lancement invariable : **SITL → honeypot → attaque/generateur**.

## Etape 0 — comment verifier

1. Dans un terminal dedie, lancer SITL :
   ```bash
   cd ~/ardupilot/ArduCopter
   sim_vehicle.py -v ArduCopter --console
   ```
2. Dans un second terminal, depuis le dossier du projet :
   ```bash
   cd ~/Telechargements/mavtrap
   python3 config.py            # affiche le resume de configuration
   python3 scripts/check_step0.py
   ```
3. Le succes attendu se termine par :
   ```
   SUCCES ETAPE 0 : SITL est accessible et le projet est pret.
   ```
