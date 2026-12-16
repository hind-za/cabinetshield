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
const CONFIANCES = { elevee: "élevée", moyenne: "moyenne", faible: "faible" };

const etat = {
  jeton: null,
  statut: "",
  gravite: "",
  page: 1,
  total: 0,
  detailId: null,
  dernierId: null,
  minuteur: null,
  numeroRequete: 0,
};

const $ = (id) => document.getElementById(id);

/* ---------- Utilitaires ---------- */

function h(balise, proprietes, ...enfants) {
  const e = document.createElement(balise);
  for (const [cle, valeur] of Object.entries(proprietes || {})) {
    if (cle === "class") e.className = valeur;
    else if (cle === "data") Object.assign(e.dataset, valeur);
    else if (valeur === true) e.setAttribute(cle, "");
    else if (valeur !== false && valeur != null) e.setAttribute(cle, valeur);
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
  await rafraichir();
  clearInterval(etat.minuteur);
  etat.minuteur = setInterval(() => {
    if (document.visibilityState === "visible") rafraichir();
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
    ? `(${aExaminer}) CabinetShield, alertes réseau`
    : "CabinetShield, alertes réseau";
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
    texte = `Capteur actif, dernier passage ${tempsRelatif(c.dernier_cycle)}.`;
  }
  zone.className = `capteur ${classe}`;
  zone.append(h("span", { class: "capteur-pastille", "aria-hidden": "true" }), h("span", null, texte));
}

/* ---------- Liste ---------- */

function construireFiltresStatut() {
  const zone = $("filtre-statut");
  const choix = [["", "Toutes"], ["a_examiner", "À examiner"], ["en_cours", "En cours"], ["traitee", "Traitées"]];
  choix.forEach(([valeur, libelle]) => {
    const bouton = h("button", { type: "button", "aria-pressed": String(etat.statut === valeur), data: { statut: valeur } }, libelle);
    bouton.addEventListener("click", () => {
      etat.statut = valeur;
      etat.page = 1;
      zone.querySelectorAll("button").forEach((b) => b.setAttribute("aria-pressed", String(b.dataset.statut === valeur)));
      rafraichir();
    });
    zone.append(bouton);
  });
}

function afficherListe(donnees) {
  etat.total = donnees.total;
  const liste = $("liste");
  vider(liste);

  const vide = $("vide");
  if (donnees.alertes.length === 0) {
    vide.hidden = false;
    vide.textContent = (etat.statut || etat.gravite)
      ? "Aucune alerte ne correspond à ces filtres. Changez de filtre pour en voir d'autres."
      : "Aucune alerte détectée pour le moment. Les nouvelles alertes apparaîtront ici automatiquement.";
  } else {
    vide.hidden = true;
  }

  donnees.alertes.forEach((a) => {
    const info = GRAVITES[a.gravite] || { nom: a.gravite };
    const bouton = h(
      "button",
      { type: "button", class: `ligne g-${a.gravite}${a.statut === "traitee" ? " ligne-traitee" : ""}`, data: { id: a.id } },
      h("span", { class: "ligne-titre" }, a.signature),
      h("span", { class: "ligne-trajet" }, trajet(a)),
      h("span", { class: "ligne-droite" },
        h("span", { class: `etiquette e-${a.gravite}` }, info.nom),
        h("span", null, STATUTS[a.statut] || a.statut),
        h("span", null, `${pluriel(a.compteur, "détection", "détections")}, ${tempsRelatif(a.derniere_vue)}`))
    );
    bouton.addEventListener("click", () => ouvrirDetail(a.id));
    liste.append(h("li", null, bouton));
  });

  const debut = donnees.total === 0 ? 0 : (donnees.page - 1) * donnees.page_size + 1;
  const fin = Math.min(donnees.page * donnees.page_size, donnees.total);
  $("position").textContent = donnees.total === 0 ? "0 alerte" : `${debut} à ${fin} sur ${donnees.total}`;
  $("precedent").disabled = donnees.page <= 1;
  $("suivant").disabled = fin >= donnees.total;
}

function parametresListe() {
  const p = new URLSearchParams({ page: String(etat.page), page_size: String(TAILLE_PAGE) });
  if (etat.statut) p.set("statut", etat.statut);
  if (etat.gravite) p.set("gravite", etat.gravite);
  return p.toString();
}

async function rafraichir() {
  const numero = ++etat.numeroRequete;
  try {
    const [resume, capteur, liste, urgentes] = await Promise.all([
      api("/api/summary"),
      api("/api/sensors/status"),
      api(`/api/alerts?${parametresListe()}`),
      api("/api/alerts?statut=a_examiner&gravite=eleve&page_size=1"),
    ]);
    if (numero !== etat.numeroRequete) return;   // une requête plus récente a pris le relais
    $("erreur-liste").hidden = true;
    afficherResume(resume, urgentes.total);
    afficherCapteur(capteur);
    afficherListe(liste);
  } catch (e) {
    if (e.statut === 401) return;
    $("erreur-liste").hidden = false;
    $("erreur-liste").textContent = e.message;
  }
}

/* ---------- Détail d'une alerte ---------- */

function remplirDetail(a) {
  const info = GRAVITES[a.gravite] || { nom: a.gravite };
  const etiquette = $("detail-gravite");
  etiquette.className = `etiquette e-${a.gravite}`;
  etiquette.textContent = `Gravité ${info.nom.toLowerCase()}`;
  $("detail-titre").textContent = a.signature;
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
    ["Source", source],
    ["Destination", dest],
    ["Protocole", a.proto || "inconnu"],
    ["Catégorie", a.categorie || "inconnue"],
    ["Signature n°", a.signature_id != null ? a.signature_id : "inconnue"],
    ["Gravité selon Suricata", a.gravite_suricata != null ? `${a.gravite_suricata} (1 = la plus forte)` : "inconnue"],
    ["Confiance de l'analyse", CONFIANCES[a.confiance] || a.confiance],
  ];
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
    if (e.statut === 401) return;
    $("erreur-liste").hidden = false;
    $("erreur-liste").textContent = e.message;
  }
}

function fermerDetail(rendreFocus = true) {
  $("detail").hidden = true;
  $("voile").hidden = true;
  etat.detailId = null;
  if (rendreFocus) {
    // Rend le focus à la ligne ouverte, même si la liste a été redessinée entre-temps.
    const cible = document.querySelector(`.ligne[data-id="${etat.dernierId}"]`) || document.querySelector(".ligne");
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
  const cibles = $("detail").querySelectorAll("button, summary, [href]");
  if (!cibles.length) return;
  const premiere = cibles[0];
  const derniere = cibles[cibles.length - 1];
  if (evenement.shiftKey && document.activeElement === premiere) { evenement.preventDefault(); derniere.focus(); }
  else if (!evenement.shiftKey && document.activeElement === derniere) { evenement.preventDefault(); premiere.focus(); }
}

/* ---------- Démarrage ---------- */

function init() {
  construireFiltresStatut();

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
  $("precedent").addEventListener("click", () => { if (etat.page > 1) { etat.page -= 1; rafraichir(); } });
  $("suivant").addEventListener("click", () => { etat.page += 1; rafraichir(); });
  $("fermer-detail").addEventListener("click", () => fermerDetail());
  $("voile").addEventListener("click", () => fermerDetail());
  document.addEventListener("keydown", pieger);

  const jetonMemorise = stockage("lire");
  if (jetonMemorise) {
    demarrerSession(jetonMemorise).catch((e) => { if (e.statut !== 401) montrerConnexion(e.message); });
  } else {
    montrerConnexion("");
  }
}

document.addEventListener("DOMContentLoaded", init);
