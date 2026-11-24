# Réflexion – limites de l'automatisation

1. Le compteur seul ne distingue pas une attaque d'un scan légitime (gestion de vulnérabilités) ni d'un utilisateur qui oublie son mot de passe : faux positifs.
2. Bloquer automatiquement une IP sur un simple seuil risque de couper un partenaire, un NAT partagé ou une IP interne critique (auto-déni de service).
3. L'enrichissement (asset critique, utilisateur, IOC/réputation) change la priorité : 5 échecs sur un serveur de prod exposé ≠ 5 échecs sur un poste de test.
4. Si l'API d'enrichissement est indisponible, le pipeline doit dégrader proprement (repli mock, `enriched=False`, pas de crash) et ne pas bloquer à l'aveugle.
5. Le script dépend de la qualité des logs : champs `srcip` absents, timestamps variables, lignes JSON partielles ; il a fallu dédoublonner et tolérer les erreurs.
6. Les quotas des API gratuites imposent cache et limitation de débit.
7. Idempotence : sans identifiant d'événement, la même alerte génère plusieurs notifications.
8. Validation humaine : automatique pour parsing/agrégation/rapport, semi-automatique pour la notification, manuelle (validation analyste) pour toute action destructive (block IP, désactivation de compte).
9. Le seuil fixe est arbitraire : il doit être ajusté selon le contexte et le bruit de l'environnement.
10. L'automatisation accélère le tri mais ne remplace pas le jugement de l'analyste.
