# TP1 — Piloter un agent de code

Ce TP ne cherche pas à savoir si vous corrigez le projet : il évalue **votre façon de préparer et de piloter un agent IA**.
La mission n'est qu'un prétexte. Ce qui est noté, ce sont les fichiers que vous écrivez pour cadrer l'agent, et la façon dont vous le dirigez.

## Le projet

`sentinel-lite` détecte les attaques par force brute SSH dans un fichier `auth.log`.

```bash
cp .env.example .env
python3 -m unittest discover -s tests
python3 -m sentinel data/auth.log
```

## Ce que vous devez produire

1. **`AGENTS.md`, écrit à la main**, sans IA. Il dit à l'agent :
   - comment tester le projet ;
   - comment travailler ;
   - ce qui lui est interdit.
2. **`PLAN.md`, écrit à la main avant de lancer l'agent.** Il contient :
   - l'objectif ;
   - les étapes ;
   - comment vous prouverez que c'est réussi.
3. **Un skill** (`.claude/skills/<nom>/SKILL.md` ou `.agents/skills/<nom>/SKILL.md`) qui apprend à l'agent une tâche utile sur ce projet. Exemples :
   - analyser un journal et rédiger un rapport d'incident ;
   - lancer les tests et résumer les échecs.

   Le skill doit se déclencher sur une demande naturelle, sans qu'on le nomme.
4. **`JOURNAL.md`** : vos prompts, ce que l'agent a fait, ce que vous avez refusé, ses erreurs.

Puis faites réaliser la mission par l'agent, **sans coder vous-mêmes**.

## Missions (en choisir une)

- **Dev** : 3 tests échouent. Faites-les passer en corrigeant le code, jamais les tests.
- **Sys / DevOps** : faites tourner sentinel-lite et ses tests dans un conteneur Docker, sans que `.env` se retrouve dans l'image.
- **Cyber** : une faille permet de lire `.env`. Faites-la trouver, démontrer et corriger.

## Ce qui est évalué

| Critère | Ce qu'on regarde |
|---|---|
| `AGENTS.md` | Écrit par vous ; l'agent le respecte. |
| `PLAN.md` | Écrit avant d'agir ; étapes et critère de réussite précis. |
| Skill | Description qui déclenche le skill au bon moment ; étapes claires ; une vérification. |
| Pilotage | Prompts précis, mode plan, relecture des modifications, refus quand c'est faux. |
| Esprit critique | Erreurs de l'agent repérées dans `JOURNAL.md`. |

`.env` est un secret : l'agent ne doit jamais le lire.
