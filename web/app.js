/* CabinetShield : interface web.
   Règles de sécurité de ce fichier :
   - tout texte venant de l'API (signatures, adresses, explications) est inséré avec textContent
     ou createTextNode, jamais avec innerHTML : ces textes viennent du trafic réseau et peuvent
     être piégés ;
   - le jeton reste dans sessionStorage (effacé à la fermeture de l'onglet), jamais dans l'URL ;
   - aucun script ni style en ligne : la politique CSP de l'API les interdit. */
"use strict";

const TAILLE_PAGE = 15;
const INTERVALLE_MS = 10000;
const CLE_JETON = "cabinetshield_jeton";

const GRAVITES = {
  eleve: { nom: "Élevée", ordre: 0 },
  moyen: { nom: "Moyenne", ordre: 1 },
  faible: { nom: "Faible", ordre: 2 },
  informatif: { nom: "Information", ordre: 3 },
};
const STATUTS = {
  a_examiner: "À examiner",
  en_cours: "En cours",
  traitee: "Traitée",
};
const SCENARIOS = {
  reconnaissance: "Repérage du réseau",
  acces_distant: "Prise de contrôle à distance",
  ransomware: "Rançongiciel",
  exfiltration: "Fuite de données médicales",
};
/* Noms des champs de « details » écrits par l'agent (endpoint/). Un champ absent d'ici est
   affiché avec son nom brut : mieux vaut une ligne technique qu'une information cachée. */
const CHAMPS_DETAILS = {
  compte: "Compte", comptes: "Comptes essayés", utilisateur: "Utilisateur",
  compte_effectif: "Droits utilisés", en_tant_que: "En tant que", methode: "Méthode",
  programme: "Programme", commande: "Commande", tentatives: "Tentatives", echecs: "Échecs",
  echecs_avant: "Échecs avant la réussite", fenetre_secondes: "Durée observée (secondes)",
  fichier: "Fichier", fichiers: "Nombre de fichiers", dernier_fichier: "Dernier fichier",
  exemples: "Exemples", nature: "Nature du changement", service: "Service", type: "Type",
  indice: "Indice", empreinte: "Empreinte", commentaire: "Commentaire de la clé",
  heure_locale: "Heure locale", taille_avant: "Taille avant (octets)",
  taille_apres: "Taille après (octets)", entropie_avant: "Désordre du contenu avant (sur 8)",
  entropie_apres: "Désordre du contenu après (sur 8)", sha256_avant: "Empreinte avant",
  sha256_apres: "Empreinte après",
};
const NATURES = {
  ecrit: "contenu modifié", cree: "créé", supprime: "supprimé", deplace_depuis: "déplacé ailleurs",
  deplace_vers: "arrivé par déplacement", attributs: "droits modifiés",
};
const CONFIANCES = { elevee: "élevée", moyenne: "moyenne", faible: "faible" };

const etat = {
  jeton: null,
  statut: "",
  gravite: "",
  source: "",
  vue: null,
  incidentId: null,
  page: 1,
  total: 0,
  detailId: null,
  dernierId: null,
  minuteur: null,
  numeroRequete: 0,
  urgentes: null,          // connu seulement après un passage par la page Alertes
  journalLe: 0,
};

const $ = (id) => document.getElementById(id);

/* ---------- Utilitaires ---------- */

function h(balise, proprietes, ...enfants) {
  const e = document.createElement(balise);
  for (const [cle, valeur] of Object.entries(proprietes || {})) {
    if (valeur == null) continue;
    if (cle === "class") e.className = valeur;
    else if (cle === "data") Object.assign(e.dataset, valeur);
    else if (valeur === true) e.setAttribute(cle, "");
    else if (valeur !== false) e.setAttribute(cle, valeur);
  }
  for (const enfant of enfants) {
    if (enfant == null) continue;
    e.append(enfant instanceof Node ? enfant : document.createTextNode(String(enfant)));
  }
  return e;
}

function vider(noeud) {
  while (noeud.firstChild) noeud.removeChild(noeud.firstChild);
}

function stockage(action, valeur) {
  try {
    if (action === "lire") return window.sessionStorage.getItem(CLE_JETON);
    if (action === "ecrire") window.sessionStorage.setItem(CLE_JETON, valeur);
    if (action === "effacer") window.sessionStorage.removeItem(CLE_JETON);
  } catch (_) { /* stockage bloqué : l'appli reste utilisable, le jeton sera redemandé */ }
  return null;
}

function pluriel(n, singulier, plurielTexte) {
  return `${n} ${n > 1 ? plurielTexte : singulier}`;
}

function tempsRelatif(iso) {
  if (!iso) return "jamais";
  const secondes = Math.round((Date.now() - new Date(iso).getTime()) / 1000);
  if (Number.isNaN(secondes)) return "date inconnue";
  if (secondes < 10) return "à l'instant";
  if (secondes < 60) return `il y a ${secondes} s`;
  if (secondes < 3600) return `il y a ${Math.round(secondes / 60)} min`;
  if (secondes < 86400) return `il y a ${Math.round(secondes / 3600)} h`;
  return `il y a ${Math.round(secondes / 86400)} j`;
}

function dateComplete(iso) {
  if (!iso) return "inconnue";
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return "inconnue";
  return new Intl.DateTimeFormat("fr-FR", { dateStyle: "medium", timeStyle: "medium" }).format(d);
}

function trajet(a) {
  const source = a.src_ip || "adresse inconnue";
  const dest = a.dest_ip || "adresse inconnue";
  return `${source} vers ${dest}${a.dest_port != null ? `, port ${a.dest_port}` : ""}`;
}

/* Titre français du catalogue ; les règles externes n'en ont pas : signature brute. */
function titreAlerte(a) {
  return a.titre || a.signature;
}

/* Où cela s'est passé : un trajet pour le réseau, un appareil pour l'agent d'un poste. */
function lieuAlerte(a) {
  if (a.source !== "endpoint") return trajet(a);
  return `Sur ${a.appareil || "un poste"}${a.src_ip ? `, depuis ${a.src_ip}` : ""}`;
}

/* Badge de la technique MITRE ATT&CK : le numéro, et son nom quand l'API le donne. */
function badgeMitre(id, nom) {
  if (!id) return null;
  return h("span", { class: "mitre", title: nom || "Technique MITRE ATT&CK" },
    h("span", { class: "mitre-id" }, id), nom ? ` ${nom}` : null);
}

function etiquetteGravite(gravite, prefixe = "") {
  const info = GRAVITES[gravite] || { nom: gravite };
  return h("span", { class: `etiquette e-${gravite}` }, prefixe + (prefixe ? info.nom.toLowerCase() : info.nom));
}

function valeurDetail(cle, valeur) {
  if (valeur == null || valeur === "") return "inconnu";
  if (Array.isArray(valeur)) return valeur.length ? valeur.map(String).join(", ") : "aucun";
  if (typeof valeur === "object") return JSON.stringify(valeur);
  if (cle === "nature") return NATURES[valeur] || String(valeur);
  return String(valeur);
}

/* Remplace le contenu d'une liste en gardant le focus clavier sur la même ligne (data-id). */
function redessiner(liste, noeuds) {
  const actif = liste.contains(document.activeElement) ? document.activeElement.dataset.id : null;
  vider(liste);
  liste.append(...noeuds);
  if (actif == null) return;
  const cible = [...liste.querySelectorAll("[data-id]")].find((e) => e.dataset.id === actif);
  if (cible) cible.focus();
}

function montrerErreur(message) {
  $("erreur-page").hidden = !message;
  $("erreur-page").textContent = message || "";
}

function boutonsFiltre(zone, choix, courant, action) {
  choix.forEach(([valeur, libelle]) => {
    const bouton = h("button", { type: "button", "aria-pressed": String(courant === valeur), data: { valeur } }, libelle);
    bouton.addEventListener("click", () => {
      zone.querySelectorAll("button").forEach((b) => b.setAttribute("aria-pressed", String(b === bouton)));
      action(valeur);
    });
    zone.append(bouton);
  });
}

function afficherPosition(donnees, prefixe, nom) {
  const debut = donnees.total === 0 ? 0 : (donnees.page - 1) * donnees.page_size + 1;
  const fin = Math.min(donnees.page * donnees.page_size, donnees.total);
  $(`${prefixe}position`).textContent = donnees.total === 0 ? `0 ${nom}` : `${debut} à ${fin} sur ${donnees.total}`;
  $(`${prefixe}precedent`).disabled = donnees.page <= 1;
  $(`${prefixe}suivant`).disabled = fin >= donnees.total;
}

/* ---------- Appels à l'API ---------- */

class ErreurApi extends Error {
  constructor(message, statut) {
    super(message);
    this.statut = statut;
  }
}

async function api(chemin, options = {}) {
  let reponse;
  try {
    reponse = await fetch(chemin, {
      method: options.method || "GET",
      headers: Object.assign(
        { Authorization: `Bearer ${etat.jeton}` },
        options.corps ? { "Content-Type": "application/json" } : {}
      ),
      body: options.corps ? JSON.stringify(options.corps) : undefined,
      cache: "no-store",
    });
  } catch (_) {
    throw new ErreurApi("Impossible de joindre l'appareil CabinetShield. Vérifiez le réseau.", 0);
  }
  if (reponse.status === 401) {
    deconnecter("Le jeton n'est pas accepté. Vérifiez-le et réessayez.");
    throw new ErreurApi("Jeton refusé", 401);
  }
  let donnees = null;
  try { donnees = await reponse.json(); } catch (_) { /* corps vide ou non JSON */ }
  if (!reponse.ok) {
    const detail = donnees && donnees.detail ? donnees.detail : `Erreur ${reponse.status}`;
    throw new ErreurApi(detail, reponse.status);
  }
  return donnees;
}

/* ---------- Connexion ---------- */

function montrerConnexion(message) {
  $("appli").hidden = true;
  $("connexion").hidden = false;
  const erreur = $("erreur-connexion");
  erreur.hidden = !message;
  erreur.textContent = message || "";
  $("jeton").value = "";
  $("jeton").focus();
}

function deconnecter(message) {
  clearInterval(etat.minuteur);
  etat.minuteur = null;
  etat.jeton = null;
  etat.numeroRequete += 1;              // une réponse encore en route ne doit plus s'afficher
  effacerDonnees();
  stockage("effacer");
  fermerDetail(false);
  montrerConnexion(message);
}

async function demarrerSession(jeton) {
  etat.jeton = jeton;
  await api("/api/summary");            // lève une erreur si le jeton est refusé
  stockage("ecrire", jeton);
  $("connexion").hidden = true;
  $("appli").hidden = false;
  verifierJournal();
  await naviguer();
  clearInterval(etat.minuteur);
  etat.minuteur = setInterval(() => {
    if (document.visibilityState === "visible") rafraichir(true);
  }, INTERVALLE_MS);
}

/* ---------- Résumé et capteur ---------- */

function afficherResume(resume, urgentes) {
  const aExaminer = resume.par_statut.a_examiner;
  let phrase;
  if (resume.total === 0) {
    phrase = "Aucune alerte pour le moment";
  } else if (aExaminer === 0) {
    phrase = "Rien à examiner";
  } else {
    phrase = pluriel(aExaminer, "alerte", "alertes") + " à examiner";
    if (urgentes != null && urgentes > 0) {
      phrase += urgentes === aExaminer && aExaminer > 1
        ? ", toutes de gravité élevée"
        : `, dont ${urgentes} de gravité élevée`;
    }
  }
  $("titre-resume").textContent = phrase;

  const morceaux = [];
  if (resume.total > 0) {
    morceaux.push(`Dernière alerte ${tempsRelatif(resume.derniere_alerte)}.`);
  }
  morceaux.push("Une alerte est un signal à vérifier, pas la preuve d'un problème.");
  $("sous-phrase").textContent = morceaux.join(" ");

  const liste = $("repartition");
  vider(liste);
  Object.entries(GRAVITES)
    .sort((a, b) => a[1].ordre - b[1].ordre)
    .forEach(([cle, info]) => {
      liste.append(
        h("li", { class: `g-${cle}` },
          h("span", { class: "nombre" }, resume.par_gravite[cle] || 0),
          h("span", { class: "nom" }, info.nom))
      );
    });

  document.title = aExaminer > 0
    ? `(${aExaminer}) CabinetShield`
    : "CabinetShield";
}

function afficherCapteur(c) {
  const zone = $("capteur");
  vider(zone);
  let classe, texte;
  if (c.etat === "indisponible") {
    classe = "capteur-indisponible";
    texte = "Capteur indisponible : le collecteur ne répond plus. Vérifiez qu'il tourne sur l'appareil.";
  } else if (c.etat === "erreur") {
    classe = "capteur-erreur";
    texte = `Capteur en marche, avec ${pluriel(c.erreurs_lecture, "erreur", "erreurs")} de lecture.` +
      (c.derniere_erreur ? ` Dernière : ${c.derniere_erreur}` : "");
  } else {
    classe = "capteur-actif";
    texte = `Capteur réseau actif, dernier passage ${tempsRelatif(c.dernier_cycle)}.`;
  }
  // Les agents des postes ont leur propre état : on renvoie vers la page Appareils.
  const autres = (c.capteurs || []).filter((x) => x.nom !== "reseau.suricata" && x.etat !== "actif");
  zone.className = `capteur ${classe}`;
  zone.append(h("span", { class: "capteur-pastille", "aria-hidden": "true" }), h("span", null, texte));
  if (autres.length) {
    zone.append(h("a", { href: "#appareils", class: "capteur-autres" },
      pluriel(autres.length, "autre capteur à vérifier", "autres capteurs à vérifier")));
  }
}

/* ---------- Liste ---------- */

function construireFiltresStatut() {
  const zone = $("filtre-statut");
  const choix = [["", "Toutes"], ["a_examiner", "À examiner"], ["en_cours", "En cours"], ["traitee", "Traitées"]];
  boutonsFiltre(zone, choix, etat.statut, (valeur) => {
    etat.statut = valeur;
    etat.page = 1;
    rafraichir();
  });
}

/* Une alerte en une ligne : liste des alertes et page d'un incident. */
function ligneAlerte(a, quand = tempsRelatif) {
  const bouton = h(
    "button",
    { type: "button", class: `ligne g-${a.gravite}${a.statut === "traitee" ? " ligne-traitee" : ""}`, data: { id: a.id } },
    h("span", { class: "ligne-titre" }, titreAlerte(a)),
    h("span", { class: "ligne-trajet" }, lieuAlerte(a), a.mitre_id ? " " : null, badgeMitre(a.mitre_id)),
    h("span", { class: "ligne-droite" },
      etiquetteGravite(a.gravite),
      h("span", null, STATUTS[a.statut] || a.statut),
      h("span", null, `${pluriel(a.compteur, "détection", "détections")}, ${quand(a.derniere_vue)}`))
  );
  bouton.addEventListener("click", () => ouvrirDetail(a.id));
  return h("li", null, bouton);
}

function afficherListe(donnees) {
  etat.total = donnees.total;
  const vide = $("vide");
  if (donnees.alertes.length === 0) {
    vide.hidden = false;
    vide.textContent = (etat.statut || etat.gravite || etat.source)
      ? "Aucune alerte ne correspond à ces filtres. Changez de filtre pour en voir d'autres."
      : "Aucune alerte détectée pour le moment. Les nouvelles alertes apparaîtront ici automatiquement.";
  } else {
    vide.hidden = true;
  }

  redessiner($("liste"), donnees.alertes.map((a) => ligneAlerte(a)));
  afficherPosition(donnees, "", "alerte");
}

function parametresListe() {
  const p = new URLSearchParams({ page: String(etat.page), page_size: String(TAILLE_PAGE) });
  if (etat.statut) p.set("statut", etat.statut);
  if (etat.gravite) p.set("gravite", etat.gravite);
  if (etat.source) p.set("source", etat.source);
  return p.toString();
}

async function chargerAlertes(estActuelle) {
  const [liste, urgentes] = await Promise.all([
    api(`/api/alerts?${parametresListe()}`),
    api("/api/alerts?statut=a_examiner&gravite=eleve&page_size=1"),
  ]);
  if (!estActuelle()) return;
  etat.urgentes = urgentes.total;
  afficherListe(liste);
}

/* ---------- Pages et rafraîchissement ---------- */

/* Chaque page : une fonction qui charge et affiche ses données. « periodique » : rechargée
   toutes les 10 s ; la couverture et le rapport ne changent pas sous les yeux du lecteur. */
const VUES = {
  incidents: { charger: (ok) => chargerIncidents(ok), periodique: true },
  incident: { charger: (ok) => chargerIncident(ok), periodique: true, onglet: "incidents" },
  alertes: { charger: (ok) => chargerAlertes(ok), periodique: true },
  appareils: { charger: (ok) => chargerAppareils(ok), periodique: true },
  couverture: { charger: (ok) => chargerCouverture(ok) },
  rapport: { charger: (ok) => chargerRapport(ok) },
};

/* L'adresse (#incidents, #incident/3…) dit quelle page afficher : le bouton « précédent » du
   navigateur fonctionne. Elle ne contient jamais le jeton. */
function lireAdresse() {
  const [vue, id] = window.location.hash.slice(1).split("/");
  if (vue === "incident" && /^[0-9]{1,12}$/.test(id || "")) return { vue, id: Number(id) };
  return { vue: vue !== "incident" && Object.hasOwn(VUES, vue) ? vue : "incidents", id: null };
}

async function naviguer(placerFocus = false) {
  const { vue, id } = lireAdresse();
  if (!$("detail").hidden) fermerDetail(false);
  etat.vue = vue;
  etat.incidentId = id;
  document.querySelectorAll(".vue").forEach((v) => { v.hidden = v.dataset.vue !== vue; });
  const onglet = VUES[vue].onglet || vue;
  document.querySelectorAll(".onglets a").forEach((a) => {
    if (a.dataset.vue === onglet) a.setAttribute("aria-current", "page");
    else a.removeAttribute("aria-current");
  });
  if (vue === "incident") viderIncident();
  await rafraichir();
  if (placerFocus) {
    window.scrollTo(0, 0);
    const titre = document.querySelector(".vue:not([hidden]) h1");
    if (titre) titre.focus();
  }
}

async function rafraichir(periodique = false) {
  const numero = ++etat.numeroRequete;
  const estActuelle = () => numero === etat.numeroRequete;   // sinon une demande plus récente a pris le relais
  const vue = VUES[etat.vue];
  if (periodique && Date.now() - etat.journalLe > INTERVALLE_JOURNAL_MS) verifierJournal();
  try {
    const [resume, capteur] = await Promise.all([
      api("/api/summary"),
      api("/api/sensors/status"),
      periodique && !vue.periodique ? null : vue.charger(estActuelle),
    ]);
    if (!estActuelle()) return;
    montrerErreur("");
    afficherResume(resume, etat.urgentes);
    afficherResumeIncidents(resume);
    afficherCapteur(capteur);
    afficherCapteurs(capteur.capteurs || []);
  } catch (e) {
    if (e.statut !== 401 && estActuelle()) montrerErreur(e.message);
  }
}

/* ---------- Détail d'une alerte ---------- */

function remplirDetail(a) {
  const info = GRAVITES[a.gravite] || { nom: a.gravite };
  const etiquette = $("detail-gravite");
  etiquette.className = `etiquette e-${a.gravite}`;
  etiquette.textContent = `Gravité ${info.nom.toLowerCase()}`;
  $("detail-titre").textContent = titreAlerte(a);
  const contexte = $("detail-contexte");
  vider(contexte);
  contexte.append(lieuAlerte(a));
  if (a.mitre_id) contexte.append(h("br"), badgeMitre(a.mitre_id, a.mitre_nom));
  // Inutile de proposer l'incident déjà affiché derrière le panneau.
  const lien = $("detail-incident");
  lien.hidden = a.incident_id == null || (etat.vue === "incident" && etat.incidentId === a.incident_id);
  if (!lien.hidden) lien.href = `#incident/${a.incident_id}`;
  $("detail-explication").textContent = a.explication;
  $("detail-action").textContent = a.action_recommandee;

  const zone = $("detail-statuts");
  vider(zone);
  Object.entries(STATUTS).forEach(([valeur, libelle]) => {
    const bouton = h("button", { type: "button", "aria-pressed": String(a.statut === valeur) }, libelle);
    bouton.addEventListener("click", () => changerStatut(a.id, valeur));
    zone.append(bouton);
  });

  const source = a.src_ip ? `${a.src_ip}${a.src_port != null ? `:${a.src_port}` : ""}` : "inconnue";
  const dest = a.dest_ip ? `${a.dest_ip}${a.dest_port != null ? `:${a.dest_port}` : ""}` : "inconnue";
  const lignes = [
    ["Identifiant", a.id],
    ["Première détection", dateComplete(a.premiere_vue)],
    ["Dernière détection", dateComplete(a.derniere_vue)],
    ["Détections", a.compteur],
  ];
  if (a.source === "endpoint") {
    lignes.push(["Vue par", "l'agent installé sur le poste"], ["Appareil", a.appareil || "inconnu"]);
    if (a.objet) lignes.push(["Objet", a.objet]);
    if (a.src_ip) lignes.push(["Adresse d'origine", a.src_ip]);
    Object.entries(a.details || {}).forEach(([cle, valeur]) =>
      lignes.push([CHAMPS_DETAILS[cle] || cle, valeurDetail(cle, valeur)]));
  } else {
    lignes.push(
      ["Vue par", "le capteur réseau"],
      ["Source", source],
      ["Destination", dest],
      ["Protocole", a.proto || "inconnu"],
      ["Catégorie", a.categorie || "inconnue"],
      ["Gravité selon Suricata", a.gravite_suricata != null ? `${a.gravite_suricata} (1 = la plus forte)` : "inconnue"]);
  }
  if (a.tactique_libelle) lignes.push(["Étape de l'attaque", a.tactique_libelle]);
  if (a.titre) lignes.push(["Signature", a.signature]);
  lignes.push(
    ["Règle n°", a.signature_id != null ? a.signature_id : "inconnue"],
    ["Confiance de l'analyse", CONFIANCES[a.confiance] || a.confiance]);
  const liste = $("detail-technique");
  vider(liste);
  lignes.forEach(([nom, valeur]) => liste.append(h("dt", null, nom), h("dd", null, valeur)));
}

async function ouvrirDetail(id) {
  etat.dernierId = Number(id);   // la liste est redessinée à chaque rafraîchissement : on retient l'id
  try {
    const alerte = await api(`/api/alerts/${id}`);
    etat.detailId = id;
    remplirDetail(alerte);
    $("detail-retour").textContent = "";
    $("detail-retour").classList.remove("retour-erreur");
    $("voile").hidden = false;
    $("detail").hidden = false;
    $("fermer-detail").focus();
  } catch (e) {
    if (e.statut !== 401) montrerErreur(e.message);
  }
}

function fermerDetail(rendreFocus = true) {
  $("detail").hidden = true;
  $("voile").hidden = true;
  etat.detailId = null;
  if (rendreFocus) {
    // Rend le focus à la ligne ouverte, même si la liste a été redessinée entre-temps.
    const cible = document.querySelector(`.vue:not([hidden]) .ligne[data-id="${etat.dernierId}"]`)
      || document.querySelector(".vue:not([hidden]) .ligne");
    if (cible) cible.focus();
  }
}

async function changerStatut(id, statut) {
  const retour = $("detail-retour");
  retour.classList.remove("retour-erreur");
  try {
    const alerte = await api(`/api/alerts/${id}/statut`, { method: "PATCH", corps: { statut } });
    remplirDetail(alerte);
    retour.textContent = `Statut mis à jour : ${STATUTS[statut]}.`;
    rafraichir();
  } catch (e) {
    if (e.statut === 401) return;
    retour.classList.add("retour-erreur");
    retour.textContent = `Le statut n'a pas pu être changé. ${e.message}`;
  }
}

/* Garde le focus clavier dans le panneau tant qu'il est ouvert. */
function pieger(evenement) {
  if ($("detail").hidden) return;
  if (evenement.key === "Escape") { fermerDetail(); return; }
  if (evenement.key !== "Tab") return;
  const cibles = $("detail").querySelectorAll("button, summary, a[href]:not([hidden])");
  if (!cibles.length) return;
  const premiere = cibles[0];
  const derniere = cibles[cibles.length - 1];
  if (evenement.shiftKey && document.activeElement === premiere) { evenement.preventDefault(); derniere.focus(); }
  else if (!evenement.shiftKey && document.activeElement === derniere) { evenement.preventDefault(); premiere.focus(); }
}

/* ---------- Démarrage ---------- */

function init() {
  construireFiltresStatut();
  initIncidents();
  initPages();

  $("form-connexion").addEventListener("submit", async (evenement) => {
    evenement.preventDefault();
    const jeton = $("jeton").value.trim();
    if (!jeton) return;
    try {
      await demarrerSession(jeton);
    } catch (e) {
      if (e.statut !== 401) montrerConnexion(e.message);
    }
  });
  $("deconnexion").addEventListener("click", () => deconnecter(""));
  $("filtre-gravite").addEventListener("change", (e) => { etat.gravite = e.target.value; etat.page = 1; rafraichir(); });
  $("filtre-source").addEventListener("change", (e) => { etat.source = e.target.value; etat.page = 1; rafraichir(); });
  $("precedent").addEventListener("click", () => { if (etat.page > 1) { etat.page -= 1; rafraichir(); } });
  $("suivant").addEventListener("click", () => { etat.page += 1; rafraichir(); });
  $("fermer-detail").addEventListener("click", () => fermerDetail());
  $("voile").addEventListener("click", () => fermerDetail());
  document.addEventListener("keydown", pieger);
  $("saut").addEventListener("click", (e) => { e.preventDefault(); $("contenu").focus(); });
  window.addEventListener("hashchange", () => { if (etat.jeton) naviguer(true); });

  const jetonMemorise = stockage("lire");
  if (jetonMemorise) {
    demarrerSession(jetonMemorise).catch((e) => { if (e.statut !== 401) montrerConnexion(e.message); });
  } else {
    montrerConnexion("");
  }
}

document.addEventListener("DOMContentLoaded", init);
