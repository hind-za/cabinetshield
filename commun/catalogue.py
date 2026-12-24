"""Catalogue des détections CabinetShield : source unique de vérité.

Chaque règle (réseau, sid 1000001-1000049 ; endpoint, sid 9000001-9000099) y est décrite une
seule fois : titre en français, gravité, explication, action, technique MITRE ATT&CK, étape
(tactique) et scénario d'attaque. Le collecteur, l'agent endpoint, la corrélation et la route
/api/couverture lisent tous ce fichier : un texte se corrige ici et nulle part ailleurs.

Principe rédactionnel : une alerte est un signal à vérifier, jamais la preuve d'une
compromission. Les textes ne doivent jamais affirmer qu'une attaque est prouvée.
Textes relus par l'étudiante B (docs/explications.md, tâche B1) puis reportés ici.

Les identifiants ATT&CK sont ceux de la matrice Enterprise ; à confirmer sur attack.mitre.org
avant la soutenance (voir docs/couverture.md).
"""
from dataclasses import dataclass

# --- Étapes d'une attaque (tactiques ATT&CK) -------------------------------------------------
TACTIQUES = {
    "acces_initial": ("TA0001", "Accès initial"),
    "persistance": ("TA0003", "Persistance"),
    "elevation": ("TA0004", "Élévation de privilèges"),
    "contournement": ("TA0112", "Neutralisation des défenses"),   # ATT&CK v20 (ex-TA0005)
    "acces_identifiants": ("TA0006", "Vol d'identifiants"),
    "decouverte": ("TA0007", "Découverte du réseau"),
    "mouvement_lateral": ("TA0008", "Propagation à d'autres appareils"),
    "collecte": ("TA0009", "Collecte de données"),
    "exfiltration": ("TA0010", "Sortie de données"),
    "commande_controle": ("TA0011", "Contrôle à distance"),
    "impact": ("TA0040", "Impact (chiffrement, destruction)"),
}

# --- Techniques ATT&CK utilisées --------------------------------------------------------------
TECHNIQUES = {
    "T1005": "Données du système local",
    "T1018": "Découverte d'appareils distants",
    "T1021.001": "Services distants : bureau à distance (RDP)",
    "T1046": "Découverte de services réseau",
    "T1048": "Exfiltration par un protocole autre que le canal de contrôle",
    "T1053.003": "Tâche planifiée : cron",
    "T1078": "Comptes valides",
    "T1098.004": "Manipulation de compte : clés SSH autorisées",
    "T1110": "Force brute (mots de passe)",
    "T1133": "Services distants exposés",
    "T1136.001": "Création de compte local",
    "T1190": "Exploitation d'une application exposée",
    "T1210": "Exploitation de services distants",
    "T1485": "Destruction de données",
    "T1486": "Chiffrement de données (rançongiciel)",
    "T1543.002": "Service système créé ou modifié (systemd)",
    "T1548.003": "Abus de sudo",
    "T1685": "Désactivation ou modification des outils de sécurité",   # ex-T1562.001
    "T1565.001": "Modification de données stockées",
    "T1571": "Port non standard",
}

# --- Scénarios de l'étude des menaces ---------------------------------------------------------
# « etapes » : ordre logique d'une attaque complète, utilisé pour dire « 3 étapes sur 5 vues ».
SCENARIOS = {
    "reconnaissance": {
        "libelle": "Repérage du réseau",
        "description": "Un appareil explore le réseau du cabinet à la recherche d'appareils "
                       "ou de services ouverts. Souvent le prélude d'une attaque, parfois un "
                       "outil d'inventaire légitime.",
        "etapes": ["decouverte"],
    },
    "acces_distant": {
        "libelle": "Prise de contrôle à distance",
        "description": "Quelqu'un tente d'entrer sur un appareil du cabinet depuis l'extérieur "
                       "(bureau à distance, SSH), de deviner un mot de passe, puis de s'installer "
                       "durablement ou d'obtenir les droits d'administrateur.",
        "etapes": ["acces_initial", "acces_identifiants", "persistance", "elevation",
                   "commande_controle"],
    },
    "ransomware": {
        "libelle": "Rançongiciel",
        "description": "Un logiciel malveillant se propage sur le réseau (souvent par le partage "
                       "de fichiers Windows, SMB), désactive les protections puis chiffre les "
                       "fichiers pour exiger une rançon.",
        "etapes": ["acces_initial", "decouverte", "mouvement_lateral", "contournement", "impact"],
    },
    "exfiltration": {
        "libelle": "Fuite de données médicales",
        "description": "Des données de patients (images DICOM, messages HL7, fichiers) quittent "
                       "le cabinet vers l'extérieur, ou un serveur d'images est exposé sur Internet.",
        "etapes": ["acces_initial", "collecte", "exfiltration"],
    },
}

GRAVITES = ("informatif", "faible", "moyen", "eleve")
CONFIANCES = ("faible", "moyenne", "elevee")


@dataclass(frozen=True)
class Regle:
    titre: str
    gravite: str
    explication: str
    action: str
    mitre: str            # identifiant de technique (clé de TECHNIQUES)
    tactique: str         # clé de TACTIQUES
    scenario: str         # clé de SCENARIOS
    # Quel appareil du cabinet est concerné ? src, dest, auto (l'appareil interne,
    # la source si les deux le sont) ou hote (l'appareil qui héberge l'agent endpoint).
    appareil: str = "auto"
    confiance: str = "elevee"

    @property
    def source(self):
        return "endpoint" if self.appareil == "hote" else "reseau"


R = Regle
SIGNATURES = {
    # =========================== RÉSEAU : règles Suricata (config/suricata/local.rules) ======
    1000001: R("Test de présence (ping)", "informatif",
               "Un appareil a envoyé un ping (test de présence) vers un autre appareil du "
               "réseau. C'est un comportement courant, sans danger en général.",
               "Aucune action nécessaire, sauf si ces pings sont très nombreux.",
               "T1018", "decouverte", "reconnaissance", "src"),
    1000002: R("Tentatives SSH répétées", "moyen",
               "Un appareil a essayé de très nombreuses fois de se connecter en SSH "
               "(outil d'administration à distance) en peu de temps. Cela ressemble à "
               "quelqu'un qui essaie de deviner un mot de passe.",
               "Notez l'adresse de l'appareil source. Si elle n'appartient pas au "
               "cabinet ou à votre prestataire, demandez-lui de la bloquer et de "
               "vérifier les mots de passe.",
               "T1110", "acces_identifiants", "acces_distant", "dest"),
    1000003: R("Connexion sortante vers un port de contrôle à distance", "eleve",
               "Un appareil du cabinet a essayé de joindre un serveur sur Internet par "
               "une « porte » (port réseau) souvent utilisée par les logiciels de prise "
               "de contrôle à distance. Cela peut indiquer un poste piraté, mais ce "
               "n'est pas une preuve.",
               "Identifiez l'appareil et demandez à son utilisateur ce qu'il faisait. En "
               "cas de doute, débranchez le câble réseau ou coupez le Wi-Fi, sans "
               "l'éteindre, et prévenez votre prestataire.",
               "T1571", "commande_controle", "acces_distant", "src"),
    1000010: R("Partage de fichiers Windows (SMB) contacté depuis Internet", "eleve",
               "Un appareil situé hors du cabinet a essayé d'accéder au partage de "
               "fichiers Windows (SMB, port 445) d'un appareil du cabinet. Ce service ne "
               "devrait jamais être joignable depuis Internet : c'est par lui que le "
               "rançongiciel WannaCry s'est propagé en 2017.",
               "Demandez à votre prestataire de fermer le port 445 sur la box ou le pare-feu, "
               "et vérifiez que l'appareil visé est à jour.",
               "T1190", "acces_initial", "ransomware", "dest"),
    1000011: R("Recherche de partages de fichiers sur de nombreux appareils", "eleve",
               "Un appareil du cabinet a essayé d'ouvrir le partage de fichiers Windows "
               "(port 445) de nombreux appareils en quelques secondes. C'est le comportement "
               "typique d'un rançongiciel qui cherche où se propager, ou d'un outil d'inventaire.",
               "Identifiez cet appareil. Si personne n'a lancé d'inventaire, débranchez-le du "
               "réseau (câble ou Wi-Fi) sans l'éteindre et prévenez votre prestataire.",
               "T1046", "decouverte", "ransomware", "src"),
    1000012: R("Ancien protocole de partage SMBv1 encore actif", "moyen",
               "Un appareil accepte encore SMBv1, une très ancienne version du partage "
               "de fichiers Windows, connue pour ses failles et utilisée par les "
               "rançongiciels WannaCry et NotPetya pour se propager.",
               "Demandez à votre prestataire de désactiver SMBv1 sur cet appareil. Si "
               "c'est un appareil d'imagerie qui ne peut pas être mis à jour, faites-le "
               "placer sur un réseau séparé.",
               "T1210", "mouvement_lateral", "ransomware", "src", "elevee"),
    1000013: R("Bureau à distance (RDP) contacté depuis Internet", "eleve",
               "Un appareil situé hors du cabinet a tenté d'ouvrir une session de bureau à "
               "distance (RDP) sur un poste du cabinet. Le RDP exposé sur Internet est l'une "
               "des premières portes d'entrée des rançongiciels.",
               "Vérifiez avec votre prestataire si un accès à distance est prévu. Sinon, faites "
               "fermer le port 3389 ; s'il est nécessaire, passez par un VPN.",
               "T1133", "acces_initial", "acces_distant", "dest"),
    1000014: R("Tentatives répétées de bureau à distance (RDP)", "eleve",
               "Un même appareil a ouvert de nombreuses connexions de bureau à distance en "
               "moins d'une minute. Cela ressemble à une tentative de deviner un mot de passe.",
               "Vérifiez les comptes du poste visé, changez les mots de passe faibles et "
               "bloquez l'adresse source si elle est inconnue.",
               "T1110", "acces_identifiants", "acces_distant", "dest"),
    1000015: R("Bureau à distance entre deux appareils du cabinet", "faible",
               "Un appareil du cabinet a ouvert une session de bureau à distance vers un autre "
               "appareil du cabinet. C'est normal pour la maintenance, mais c'est aussi ainsi "
               "qu'un attaquant passe d'un poste à l'autre.",
               "Vérifiez qu'une maintenance était prévue à ce moment-là. Si personne "
               "n'intervenait, prévenez votre prestataire : un attaquant passe souvent "
               "ainsi d'un poste à l'autre.",
               "T1021.001", "mouvement_lateral", "ransomware", "src", "moyenne"),
    1000016: R("Connexion SSH depuis Internet", "moyen",
               "Un appareil situé hors du cabinet a essayé d'ouvrir une session SSH "
               "(outil d'administration à distance) sur un appareil du cabinet.",
               "Demandez à votre prestataire si un accès à distance est prévu. Sinon, "
               "faites fermer le port 22 sur la box ou le pare-feu.",
               "T1133", "acces_initial", "acces_distant", "dest"),
    1000017: R("Images médicales (DICOM) envoyées vers l'extérieur", "eleve",
               "Un appareil du cabinet a ouvert une connexion vers un serveur externe sur le "
               "port des images médicales (DICOM, 104 ou 11112). Des images de patients "
               "pourraient quitter le cabinet.",
               "Vérifiez s'il s'agit d'un envoi prévu (radiologue, hébergeur agréé). Sinon, "
               "débranchez l'appareil émetteur du réseau sans l'éteindre et prévenez le "
               "responsable du traitement.",
               "T1048", "exfiltration", "exfiltration", "src"),
    1000018: R("Échange DICOM vers l'extérieur sur un port inhabituel", "eleve",
               "Le contenu d'une connexion sortante est un échange d'images médicales (DICOM), "
               "mais sur un port qui n'est pas le port habituel. C'est une manière de faire "
               "passer des images inaperçues.",
               "Identifiez l'appareil émetteur et le destinataire ; en cas de doute, "
               "débranchez l'appareil du réseau sans l'éteindre et prévenez le responsable "
               "du traitement.",
               "T1048", "exfiltration", "exfiltration", "src"),
    1000019: R("Serveur d'images médicales (PACS) contacté depuis Internet", "eleve",
               "Un appareil situé hors du cabinet a contacté le service d'images médicales "
               "(DICOM) d'un appareil du cabinet. Des millions d'images de patients ont déjà "
               "été exposées de cette manière dans le monde.",
               "Faites fermer immédiatement les ports 104 et 11112 vers l'extérieur et "
               "vérifiez avec l'éditeur du PACS qui doit y accéder.",
               "T1190", "acces_initial", "exfiltration", "dest"),
    1000020: R("Messages de santé (HL7) envoyés vers l'extérieur", "eleve",
               "Un appareil du cabinet envoie des messages HL7 (dossiers, résultats, "
               "rendez-vous) vers un serveur externe. Ces messages contiennent souvent des "
               "données de patients en clair.",
               "Vérifiez s'il s'agit d'une interface prévue (laboratoire, hébergeur). Sinon, "
               "débranchez l'appareil émetteur du réseau sans l'éteindre et prévenez le "
               "responsable du traitement.",
               "T1048", "exfiltration", "exfiltration", "src"),
    1000021: R("Volume important de données envoyé vers l'extérieur", "moyen",
               "Un appareil du cabinet a envoyé plus de 100 Mo vers l'extérieur dans une "
               "seule connexion. Ce peut être une sauvegarde en ligne ou une mise à jour, "
               "mais aussi une fuite de données.",
               "Vérifiez si une sauvegarde en ligne, une mise à jour ou un envoi "
               "volumineux (examens, imagerie) était prévu à cette heure-là. Sinon, "
               "prévenez votre prestataire et le responsable du traitement des données "
               "(en général le médecin titulaire).",
               "T1048", "exfiltration", "exfiltration", "src", "moyenne"),
    1000022: R("Balayage de ports sur le réseau du cabinet", "moyen",
               "Un appareil a frappé à un très grand nombre de « portes » (ports réseau) "
               "des appareils du cabinet en quelques secondes. C'est ainsi qu'on repère "
               "les services ouverts avant une attaque ; c'est aussi ce que fait un "
               "outil d'inventaire de votre prestataire.",
               "Demandez à votre prestataire s'il faisait un inventaire. Sinon, "
               "identifiez l'appareil source et prévenez-le.",
               "T1046", "decouverte", "reconnaissance", "src", "moyenne"),

    # =========================== ENDPOINT : agent (endpoint/) ================================
    9000001: R("Fichier appât modifié", "eleve",
               "Un fichier appât, placé exprès parmi les dossiers patients et que personne "
               "n'a de raison d'ouvrir, vient d'être modifié. C'est le signe le plus fiable "
               "d'un rançongiciel en train de chiffrer les fichiers.",
               "Débranchez immédiatement l'appareil du réseau (câble ou Wi-Fi) sans l'éteindre, "
               "puis appelez votre prestataire informatique.",
               "T1486", "impact", "ransomware", "hote"),
    9000002: R("Fichier appât supprimé ou renommé", "eleve",
               "Un fichier appât, que personne n'a de raison de toucher, a été supprimé ou "
               "renommé. Les rançongiciels renomment souvent les fichiers qu'ils chiffrent.",
               "Débranchez immédiatement l'appareil du réseau sans l'éteindre, puis appelez "
               "votre prestataire informatique.",
               "T1486", "impact", "ransomware", "hote"),
    9000003: R("Fichier appât ouvert", "moyen",
               "Un fichier appât a été ouvert. C'est un faux fichier, placé exprès parmi "
               "les dossiers patients, que personne n'a de raison de consulter : "
               "quelqu'un, ou un programme, parcourt peut-être les dossiers.",
               "Demandez qui utilisait l'appareil à ce moment-là. Si personne, prévenez votre "
               "prestataire.",
               "T1005", "collecte", "exfiltration", "hote", "moyenne"),
    9000004: R("Modification massive de fichiers patients", "eleve",
               "Un grand nombre de fichiers des dossiers patients ont été modifiés en moins "
               "d'une minute. Ce rythme est typique d'un rançongiciel.",
               "Débranchez l'appareil du réseau sans l'éteindre et appelez votre prestataire. "
               "Ne supprimez rien : les fichiers serviront à l'analyse.",
               "T1486", "impact", "ransomware", "hote"),
    9000005: R("Fichier patient devenu illisible (chiffré)", "eleve",
               "Le contenu d'un fichier patient est devenu du « bruit » aléatoire, ce "
               "qui est la signature d'un fichier chiffré par un rançongiciel. Cela peut "
               "aussi arriver quand un logiciel compresse ou protège lui-même le "
               "fichier.",
               "Essayez d'ouvrir le fichier. S'il est illisible, débranchez l'appareil du "
               "réseau sans l'éteindre et appelez votre prestataire.",
               "T1486", "impact", "ransomware", "hote", "moyenne"),
    9000006: R("Fichier de rançon ou extension de rançongiciel", "eleve",
               "Un fichier dont le nom ressemble à une demande de rançon (« LISEZ-MOI », "
               "« DECRYPT ») ou à une extension de rançongiciel (.locked, .encrypted…) est "
               "apparu dans les dossiers patients.",
               "Ne payez rien et ne répondez pas aux auteurs. Prenez une photo du "
               "message de rançon (avec votre téléphone), débranchez l'appareil du "
               "réseau sans l'éteindre et appelez votre prestataire.",
               "T1486", "impact", "ransomware", "hote", "moyenne"),
    9000007: R("Fichier système sensible modifié", "moyen",
               "Un fichier qui contrôle les comptes, les droits d'administrateur ou les "
               "programmes lancés au démarrage a été modifié. C'est normal pendant une "
               "mise à jour ou une intervention ; c'est aussi une façon pour un "
               "attaquant de s'installer durablement.",
               "Demandez à votre prestataire si une mise à jour ou une intervention a eu "
               "lieu à ce moment-là. Sinon, demandez-lui de vérifier l'appareil.",
               "T1543.002", "persistance", "acces_distant", "hote", "moyenne"),
    9000008: R("Nouvelle clé SSH autorisée", "eleve",
               "Une nouvelle clé d'accès SSH a été ajoutée à un compte. Celui qui possède "
               "cette clé peut se connecter sans mot de passe, depuis n'importe où.",
               "Vérifiez auprès de votre prestataire que cette clé était prévue. Sinon, "
               "retirez-la et changez les mots de passe du compte.",
               "T1098.004", "persistance", "acces_distant", "hote"),
    9000009: R("Suppression massive de fichiers patients", "eleve",
               "Un grand nombre de fichiers des dossiers patients ont été supprimés en "
               "moins d'une minute. Cela peut être un rangement volontaire, mais aussi "
               "un rançongiciel ou un acte de malveillance.",
               "Si personne n'a fait de rangement, débranchez l'appareil du réseau sans "
               "l'éteindre et appelez votre prestataire. Ne restaurez rien vous-même : "
               "vérifiez d'abord avec lui que la sauvegarde est saine.",
               "T1485", "impact", "ransomware", "hote"),
    9000010: R("Échecs répétés de connexion SSH", "moyen",
               "De nombreux mots de passe faux ont été essayés en peu de temps pour se "
               "connecter à cet appareil par SSH.",
               "Vérifiez que l'adresse source est connue. Utilisez des mots de passe longs "
               "ou des clés, et bloquez l'adresse si elle est inconnue.",
               "T1110", "acces_identifiants", "acces_distant", "hote"),
    9000011: R("Connexion SSH réussie après de nombreux échecs", "eleve",
               "Quelqu'un a réussi à se connecter par SSH depuis une adresse qui venait "
               "d'échouer plusieurs fois : un mot de passe a peut-être été deviné.",
               "Vérifiez immédiatement qui s'est connecté. Si ce n'est pas prévu, changez le "
               "mot de passe du compte et prévenez votre prestataire.",
               "T1078", "acces_identifiants", "acces_distant", "hote"),
    9000012: R("Mot de passe administrateur (sudo) refusé", "moyen",
               "Quelqu'un a essayé d'obtenir les droits d'administrateur de l'appareil "
               "(commande sudo) avec un mot de passe incorrect. Une faute de frappe est "
               "l'explication la plus fréquente.",
               "Demandez qui utilisait l'appareil à ce moment-là. Si les refus se "
               "répètent sans explication, prévenez votre prestataire.",
               "T1548.003", "elevation", "acces_distant", "hote", "moyenne"),
    9000013: R("Compte non autorisé à devenir administrateur", "eleve",
               "Un compte qui n'a pas le droit d'administrer l'appareil a essayé de le "
               "faire (commande sudo). Un utilisateur ordinaire n'a normalement aucune "
               "raison de le tenter.",
               "Demandez à la personne qui utilise ce compte ce qu'elle voulait faire. "
               "Si personne ne le sait, prévenez votre prestataire.",
               "T1548.003", "elevation", "acces_distant", "hote"),
    9000014: R("Commande exécutée en administrateur", "informatif",
               "Une commande a été exécutée avec les droits d'administrateur (sudo). C'est "
               "normal lors de la maintenance ; elle est gardée pour la traçabilité.",
               "Aucune action nécessaire si une intervention était en cours.",
               "T1548.003", "elevation", "acces_distant", "hote", "moyenne"),
    9000015: R("Connexion SSH réussie", "informatif",
               "Quelqu'un s'est connecté à cet appareil par SSH (administration à "
               "distance). La connexion est enregistrée pour la traçabilité.",
               "Aucune action nécessaire si la connexion était prévue.",
               "T1078", "acces_initial", "acces_distant", "hote", "moyenne"),
    9000016: R("Nouveau compte utilisateur créé", "moyen",
               "Un nouveau compte a été créé sur cet appareil. Un attaquant peut créer un "
               "compte pour revenir plus tard.",
               "Vérifiez que la création de ce compte était prévue.",
               "T1136.001", "persistance", "acces_distant", "hote"),
    9000017: R("Service de sécurité arrêté", "eleve",
               "Un service de protection (Suricata, auditd ou CabinetShield lui-même) a "
               "été arrêté. Les rançongiciels désactivent souvent les protections juste "
               "avant de chiffrer les fichiers.",
               "Demandez à votre prestataire si une maintenance était en cours. Sinon, "
               "prévenez-le immédiatement : l'appareil n'est peut-être plus surveillé.",
               "T1685", "contournement", "ransomware", "hote"),
    9000018: R("Tâche planifiée créée ou modifiée", "moyen",
               "Une tâche qui se lance automatiquement à heure fixe (cron) a été ajoutée ou "
               "modifiée. C'est une manière courante de s'installer durablement.",
               "Vérifiez avec votre prestataire que cette tâche est prévue.",
               "T1053.003", "persistance", "acces_distant", "hote", "moyenne"),
    9000019: R("Fichier patient modifié hors des heures d'ouverture", "faible",
               "Un fichier patient a été modifié en dehors des heures d'ouverture du "
               "cabinet. Un travail en soirée l'explique souvent ; sinon, cela mérite "
               "une vérification.",
               "Vérifiez si quelqu'un travaillait à ce moment-là, sur place ou à "
               "distance.",
               "T1565.001", "impact", "ransomware", "hote", "faible"),
}
del R

# Ce que CabinetShield ne détecte pas : à afficher honnêtement (page Couverture).
LIMITES = [
    {"sujet": "Trafic chiffré (HTTPS, VPN)",
     "explication": "Suricata voit les adresses et les volumes, pas le contenu. Une fuite par un "
                    "site web chiffré n'est repérée que par son volume (règle 1000021)."},
    {"sujet": "Hameçonnage (faux e-mails)",
     "explication": "Les e-mails ne passent pas par le capteur. Seules les conséquences "
                    "(connexion de contrôle, chiffrement) peuvent être repérées."},
    {"sujet": "Abus par une personne autorisée",
     "explication": "Un membre du personnel qui consulte des dossiers avec son propre compte ne "
                    "produit aucun signal anormal ; il faut les journaux du logiciel médical."},
    {"sujet": "Appareils sans agent",
     "explication": "La surveillance des fichiers ne couvre que l'appareil où l'agent est "
                    "installé. Les autres postes ne sont vus que par le réseau."},
    {"sujet": "Trafic hors du port miroir",
     "explication": "Le Wi-Fi invité, les connexions 4G et les échanges entre deux appareils "
                    "d'un même commutateur non miroité échappent au capteur réseau."},
    {"sujet": "Logiciel médical hébergé (cloud)",
     "explication": "Un dossier patient hébergé chez un éditeur est protégé par l'éditeur ; "
                    "CabinetShield ne voit que la connexion du cabinet vers lui."},
    {"sujet": "Attaquant ayant les droits administrateur",
     "explication": "Un attaquant root peut arrêter l'agent (alerte 9000017) ou modifier la "
                    "base ; le journal d'audit chaîné rend toutefois la falsification visible."},
]


def regle(signature_id):
    """La règle du catalogue, ou None."""
    return SIGNATURES.get(signature_id)


def libelle_technique(mitre_id):
    return TECHNIQUES.get(mitre_id)


def couverture():
    """Tableau de couverture par scénario (route /api/couverture)."""
    resultat = []
    for cle, sc in SCENARIOS.items():
        etapes = []
        for t in sc["etapes"]:
            detections = [
                {"signature_id": sid, "titre": r.titre, "source": r.source, "gravite": r.gravite,
                 "mitre_id": r.mitre, "mitre_nom": TECHNIQUES[r.mitre]}
                for sid, r in sorted(SIGNATURES.items()) if r.scenario == cle and r.tactique == t
            ]
            etapes.append({"tactique": t, "tactique_id": TACTIQUES[t][0],
                           "libelle": TACTIQUES[t][1], "detections": detections,
                           "couverte": bool(detections)})
        resultat.append({"scenario": cle, "libelle": sc["libelle"],
                         "description": sc["description"], "etapes": etapes})
    return {"scenarios": resultat, "limites": LIMITES}

# Règles sans entrée ci-dessus (ex. Emerging Threats) : scénario déduit de la catégorie
# Suricata, avec une confiance moindre. (scénario, tactique, technique ou None)
PAR_CATEGORIE = {
    "Attempted Reconnaissance": ("reconnaissance", "decouverte", "T1046"),
    "Detection of a Network Scan": ("reconnaissance", "decouverte", "T1046"),
    "Attempted Information Leak": ("reconnaissance", "decouverte", None),
    "A Network Trojan was detected": ("acces_distant", "commande_controle", None),
    "Attempted Administrator Privilege Gain": ("acces_distant", "elevation", None),
    "Web Application Attack": ("acces_distant", "acces_initial", "T1190"),
}
