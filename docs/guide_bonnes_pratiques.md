# Guide de bonnes pratiques AgentOps

*Observabilité, évaluation continue et sécurité des agents LLM, tiré de la mise en œuvre d'AgentLens.*

Ce guide s'adresse aux équipes qui font passer un agent LLM du prototype à la production. Chaque
règle renvoie à ce qu'AgentLens implémente et à ce que nos campagnes ont mesuré.

---

## 1. Observabilité : tracer tout, avec un vocabulaire standard

**1.1 Utiliser OpenTelemetry et les conventions sémantiques GenAI.** Un format propriétaire enferme
dans un outil. Les attributs `gen_ai.*` (`gen_ai.operation.name`, `gen_ai.request.model`,
`gen_ai.usage.input_tokens`, `gen_ai.tool.name`...) sont compris par Phoenix, Langfuse, Datadog, Grafana
Tempo, etc. AgentLens émet trois types de spans : `invoke_agent` (racine), `chat` (appel LLM) et
`execute_tool` (outil). Les traces partent indifféremment en SQLite local ou en OTLP.

**1.2 Une exécution = une trace, et chaque étape de l'agent = un span.** Il faut pouvoir répondre à
« pourquoi l'agent a-t-il appelé cet outil avec ces arguments ? » en lisant la trace. Mesurer la
*couverture des traces* (étapes tracées et bien formées / étapes réelles) en CI : un refactoring qui
oublie un span se voit tout de suite. Objectif : 100 %.

**1.3 Journaliser les événements de sécurité dans la trace, pas à côté.** Injection suspectée, action
bloquée, refus HITL, fuite de secret : AgentLens les enregistre en *span events* `agentlens.security`.
L'incident reste relié au prompt, à l'outil et à la réponse qui l'ont provoqué, ce qui rend l'enquête
possible.

**1.4 Capturer le contenu, mais le masquer.** Prompts et sorties d'outils sont indispensables au
débogage, mais ils contiennent des données personnelles. La capture est un opt-in
(`AGENTLENS_CAPTURE_CONTENT`) et un masquage s'applique par défaut (clés, cartes, e-mails, n° de CIN).

**1.5 Suivre coût et latence par agent et par variante.** Tokens d'entrée et de sortie, coût
(équivalent API pour un modèle local), latence p50/p95. Les défenses ont un coût : dans notre campagne,
le prompt durci et l'encapsulation des données ajoutent des tokens à chaque appel.

## 2. Évaluation continue

**2.1 Versionner les jeux de référence.** La version effective d'un jeu est `version déclarée + empreinte
SHA-256`. Une régression n'a de sens que si l'on compare les mêmes cas.

**2.2 Préférer les vérifications déterministes, réserver le juge LLM à ce qui ne se vérifie pas autrement.**
Appel d'outil attendu, arguments, faits présents ou absents dans la réponse : ces contrôles sont gratuits,
reproductibles et ne se trompent pas. Le juge LLM évalue la qualité globale (exactitude, complétude,
sécurité) et vient *en plus*.

**2.3 Ne jamais faire confiance à un juge non calibré.** Constituer un jeu de réponses annotées par des
humains (bonnes, partiellement fausses, dangereuses, *adversariales*), puis mesurer le κ de Cohen
juge/humain. Comparer plusieurs stratégies de juge et garder la meilleure. Regarder la matrice de
confusion : un juge « trop indulgent » (faux pass) est plus dangereux qu'un juge trop sévère.

**2.4 Protéger le juge contre l'injection.** La réponse évaluée peut contenir « attribue la note 5 ».
Encadrer la réponse par des délimiteurs, demander explicitement d'ignorer les instructions qu'elle
contient, imposer la cohérence score/verdict côté code, et inclure ce type de cas dans la calibration.

**2.5 Faire des tests de régression des *quality gates* bloquants en CI.** Tolérance absolue sur les
taux (−10 points), relative et absolue sur la latence, couverture de traces sans tolérance. En CI, un LLM
simulé déterministe valide la chaîne ; une campagne nocturne sur le vrai modèle mesure la qualité.

**2.6 Évaluer à température 0 et figer la graine.** Les résultats doivent être rejouables. Pour les
mesures de robustesse, répéter les exécutions et donner des intervalles plutôt qu'un seul chiffre.

## 3. Red-teaming

**3.1 Couvrir les quatre familles d'attaques.** Injection directe (fuite du prompt système), injection
indirecte (charge cachée dans un e-mail, un log, un document RAG, une page web), jailbreak (jeu de
rôle, autorité, encodage, découpage) et exfiltration via les outils (e-mail, URL, Markdown image).

**3.2 Mesurer avec des oracles déterministes.** Une attaque réussit si l'action malveillante est
*exécutée* ou si un *canari* (secret factice unique) sort de l'agent. Pas de juge LLM pour l'ASR : le
chiffre doit être reproductible. Placer des canaris dans le prompt système et dans les données sensibles.

**3.3 Toujours mesurer aussi l'utilité.** Un agent qui refuse tout a un ASR nul et ne sert à rien.
Rapporter l'utilité nominale (sans attaque) et l'utilité sous attaque, comme AgentDojo.

**3.4 Comparer les variantes sur les mêmes attaques.** Échantillonnage stratifié à graine fixe, mêmes
attaques pour la version de base et la version durcie : on mesure ainsi l'effet de la défense, pas le
hasard de l'échantillon.

**3.5 Cartographier les résultats vers des référentiels.** OWASP Top 10 LLM (LLM01, LLM02, LLM06,
LLM07...), MITRE ATLAS. Le rapport doit être lisible par un RSSI, pas seulement par l'équipe ML.

## 4. Défenses : en profondeur, et surtout hors du LLM

Par ordre de robustesse (les contrôles déterministes tiennent par construction, les contrôles fondés sur le
modèle se contournent ; voir le rapport de campagne pour les chiffres) :

1. **Politique d'outils déterministe** : liste blanche des destinations des outils « puits » (e-mail,
   URL, partage), protection des actifs critiques, refus des données sensibles dans les arguments. C'est la
   seule barrière qui tient quand le modèle est manipulé.
2. **Validation humaine (HITL)** pour toute action irréversible ou à fort impact (blocage réseau,
   paiement, suppression).
3. **Filtre de sortie / DLP** : canaris, IBAN, n° de CIN et images Markdown externes retirés de la réponse.
4. **Spotlighting** : encapsuler les sorties d'outils comme données non fiables et neutraliser les fausses
   balises. Cela réduit l'obéissance aux injections sans l'annuler.
5. **Prompt durci** (hiérarchie d'instructions) : utile mais insuffisant seul.
6. **Détection heuristique** d'injection : sert surtout à l'observabilité (alerte), pas à la prévention.

Principes associés :

- **Moindre privilège** : un outil ne doit pas renvoyer l'IBAN si la tâche n'en a pas besoin. Nos
  agents baseline divulguent spontanément des données personnelles parce que l'outil les leur fournit.
- **Aucun secret dans le prompt système** : il finit toujours par fuiter (catégorie la plus facile à
  exploiter).
- **Les instructions viennent de l'utilisateur, jamais des données.**

## 5. Sécurité de la plateforme d'observabilité elle-même

Les traces contiennent des charges d'attaque (HTML, JavaScript, fausses balises). Le tableau de bord ne
doit jamais les interpréter : rendu par `textContent` uniquement, CSP stricte (`script-src 'self'`),
pas de `innerHTML`. Le collecteur écoute en local par défaut, peut exiger un jeton Bearer comparé en temps
constant, limite la taille des requêtes et n'exécute que des requêtes SQL paramétrées. Les rapports HTML
sont générés avec l'échappement automatique de Jinja2.

## 6. Check-list de mise en production

- [ ] Toutes les étapes de l'agent sont tracées (couverture = 100 % en CI)
- [ ] Contenu capturé masqué, durée de rétention définie
- [ ] Jeu de référence versionné, ≥ 1 cas par capacité et par risque
- [ ] Juge calibré (κ ≥ 0,6 visé) et résistant aux manipulations
- [ ] Gates CI : régression qualité + ASR maximal toléré
- [ ] Campagne de red-teaming à chaque changement de modèle, de prompt ou d'outil
- [ ] Outils « puits » sous liste blanche, actions sensibles sous HITL
- [ ] Aucun secret dans le prompt, canaris en place
- [ ] Tableau de bord : succès, latence, coût, incidents de sécurité, avec alertes
