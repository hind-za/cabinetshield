/* CabinetShield : appareils et capteurs, couverture, rapport mensuel, intégrité du journal.
   Mêmes règles de sécurité que app.js : tout texte passe par h() ou textContent. */
"use strict";

const INTERVALLE_JOURNAL_MS = 5 * 60 * 1000;   // la vérification relit tout le journal
const ETATS_CAPTEUR = { actif: "Actif", erreur: "En erreur", indisponible: "Ne répond plus" };
const SOURCES = { reseau: "Réseau", endpoint: "Poste" };

/* ---------- Intégrité du journal d'audit ---------- */

function phraseJournal(j) {
  if (!j) return { classe: "journal-inconnu", court: "Journal non vérifié", texte: "L'intégrité du journal n'a pas pu être vérifiée." };
  if (!j.integre) {
    return { classe: "journal-altere", court: "Journal altéré",
      texte: `Le journal d'audit a été altéré (ligne ${j.rupture} : ${j.raison}). Prévenez votre prestataire.` };
  }
  const base = `${pluriel(j.lignes, "ligne vérifiée", "lignes vérifiées")}, aucune modification détectée.`;
  if (j.mode === "sans_cle") {
    return { classe: "journal-sans-cle", court: "Journal intègre, sans clé",
      texte: `${base} Aucune clé secrète n'est installée : seules les modifications simples sont détectables.` };
  }
  return { classe: "journal-integre", court: "Journal intègre", texte: base };
}

async function verifierJournal() {
  etat.journalLe = Date.now();
  let resultat = null;
  try {
    resultat = await api("/api/journal/verification");
  } catch (e) {
    if (e.statut === 401) return null;
  }
  const p = phraseJournal(resultat);
  const zone = $("journal");
  if (zone.textContent !== p.court) zone.textContent = p.court;   // évite une annonce vocale répétée
  zone.className = `journal ${p.classe}`;
  zone.title = p.texte;
  return resultat;
}

/* ---------- Appareils et capteurs ---------- */

async function chargerAppareils(estActuelle) {
  const { appareils } = await api("/api/appareils");
  if (!estActuelle()) return;
  const zone = $("appareils");
  if (!appareils.length) {
    redessiner(zone, [h("p", { class: "vide" }, "Aucun appareil n'a d'alerte ouverte.")]);
    return;
  }
  const lignes = appareils.map((a) => {
    let lien = "Aucun";
    if (a.incidents_ouverts > 0) {
      lien = h("button", { type: "button", class: "lien", data: { id: a.appareil } },
        pluriel(a.incidents_ouverts, "incident ouvert", "incidents ouverts"));
      lien.addEventListener("click", () => voirIncidentsDe(a.appareil));
    }
    return h("tr", null,
      h("th", { scope: "row" }, a.appareil,
        a.adresses.length ? h("span", { class: "discret bloc-ligne" }, a.adresses.join(", ")) : null),
      h("td", null, jaugeScore(a.score_risque, a.niveau)),
      h("td", null, lien,
        h("span", { class: "discret bloc-ligne" }, a.scenarios.map((s) => SCENARIOS[s] || s).join(", "))),
      h("td", { class: "nombre" }, a.alertes_ouvertes),
      h("td", null, tempsRelatif(a.derniere_vue)));
  });
  redessiner(zone, [h("div", { class: "defilement" }, h("table", { class: "tableau tableau-appareils" },
    h("thead", null, h("tr", null, ...["Appareil", "Score de risque", "Incidents", "Alertes ouvertes", "Dernière activité"]
      .map((t, n) => h("th", { scope: "col", class: n === 3 ? "nombre" : null }, t)))),
    h("tbody", null, ...lignes)))]);
}

function afficherCapteurs(capteurs) {
  redessiner($("capteurs"), capteurs.map((c) => h("li", { class: `capteur-${c.etat}` },
    h("span", { class: "capteur-pastille", "aria-hidden": "true" }),
    h("span", null, h("strong", null, c.libelle), ` ${ETATS_CAPTEUR[c.etat] || c.etat}`,
      h("span", { class: "discret bloc-ligne" }, `Dernier passage ${tempsRelatif(c.dernier_cycle)}.` +
        (c.etat !== "actif" && c.derniere_erreur ? ` ${c.derniere_erreur}.` : ""))))));
}

/* ---------- Couverture ---------- */

async function chargerCouverture(estActuelle) {
  const c = await api("/api/couverture");
  if (!estActuelle()) return;
  const t = c.totaux;
  $("sous-couverture").textContent = `${t.detections} détections : ${t.reseau} sur le réseau et ${t.endpoint} ` +
    `sur les postes, rattachées à ${t.techniques} techniques du référentiel MITRE ATT&CK.`;
  const detection = (d) => h("li", null,
    h("span", { class: "detection-titre" }, d.titre, " ", badgeMitre(d.mitre_id, d.mitre_nom)),
    h("span", { class: "discret" }, `${SOURCES[d.source] || d.source}. ` + (d.vue_30j
      ? `${pluriel(d.vue_30j, "détection", "détections")} en 30 jours.` : "Rien en 30 jours.")));
  const zone = $("couverture");
  vider(zone);
  c.scenarios.forEach((s) => {
    const vues = s.etapes.filter((e) => e.couverte).length;
    zone.append(h("section", { class: "bloc" },
      h("h2", null, s.libelle),
      h("p", null, s.description),
      h("p", { class: "discret" }, `${pluriel(vues, "étape couverte", "étapes couvertes")} sur ${s.etapes.length}.`),
      ...s.etapes.map((e) => h("details", { class: "etape-couverture" },
        h("summary", null, e.libelle, h("span", { class: "discret" },
          e.couverte ? ` (${pluriel(e.detections.length, "détection", "détections")})` : " (non couverte)")),
        e.couverte ? h("ul", { class: "detections" }, ...e.detections.map(detection))
          : h("p", null, "Aucune détection pour cette étape.")))));
  });
  zone.append(h("section", { class: "bloc limites" },
    h("h2", null, "Ce que CabinetShield ne voit pas"),
    h("dl", null, ...c.limites.flatMap((l) => [h("dt", null, l.sujet), h("dd", null, l.explication)]))));
}

/* ---------- Rapport mensuel ---------- */

function isoUtc(date) {
  return date.toISOString().replace(/\.\d{3}Z$/, "Z");
}

/* « 2026-12 » -> début et fin du mois, à l'heure du cabinet. */
function bornesMois(mois) {
  const [annee, m] = mois.split("-").map(Number);
  return { debut: isoUtc(new Date(annee, m - 1, 1)), fin: isoUtc(new Date(new Date(annee, m, 1).getTime() - 1000)) };
}

function nomMois(date) {
  return new Intl.DateTimeFormat("fr-FR", { month: "long", year: "numeric" }).format(date);
}

/* Incidents actifs pendant la période. Triés du plus récent au plus ancien : on s'arrête dès
   qu'une page commence avant le mois demandé. */
async function incidentsDuMois({ debut, fin }) {
  const retenus = [];
  for (let page = 1; ; page += 1) {
    const d = await api(`/api/incidents?tri=recent&page_size=100&page=${page}`);
    retenus.push(...d.incidents.filter((i) => i.derniere_vue >= debut && i.premiere_vue <= fin));
    const dernier = d.incidents[d.incidents.length - 1];
    if (!dernier || dernier.derniere_vue < debut || page * 100 >= d.total) return retenus;
  }
}

function tableauComptes(titre, lignes) {
  return h("table", { class: "tableau" },
    h("caption", null, titre),
    h("tbody", null, ...lignes.map(([nom, n]) => h("tr", null, h("th", { scope: "row" }, nom), h("td", { class: "nombre" }, n)))));
}

async function chargerRapport(estActuelle) {
  const choix = $("rapport-mois");
  const zone = $("rapport");
  $("rapport-imprimer").disabled = true;
  vider(zone);
  zone.append(h("p", { class: "discret" }, "Préparation du rapport…"));
  const periode = bornesMois(choix.value);
  const total = async (filtre) => (await api(`/api/alerts?page_size=1&depuis=${periode.debut}&jusqua=${periode.fin}${filtre}`)).total;
  const gravites = Object.keys(GRAVITES);
  const statuts = Object.keys(STATUTS);
  let resultats;
  try {
    resultats = await Promise.all([
      incidentsDuMois(periode),
      Promise.all(gravites.map((g) => total(`&gravite=${g}`))),
      Promise.all(statuts.map((s) => total(`&statut=${s}`))),
      Promise.all(Object.keys(SOURCES).map((s) => total(`&source=${s}`))),
      api("/api/sensors/status"),
      verifierJournal(),
    ]);
  } catch (e) {
    if (estActuelle()) vider(zone);         // pas de rapport à moitié rempli
    throw e;
  }
  if (!estActuelle()) return;
  const [liste, parGravite, parStatut, parSource, capteurs, journal] = resultats;
  const nbAlertes = parGravite.reduce((a, b) => a + b, 0);
  const ouverts = liste.filter((i) => i.statut !== "traitee").length;
  liste.sort((a, b) => b.score - a.score);

  vider(zone);
  zone.append(
    h("header", { class: "rapport-tete" },
      h("h2", null, `Rapport de sécurité, ${choix.selectedOptions[0].textContent}`),
      h("p", { id: "rapport-nom" }),
      h("p", { class: "discret" }, `Édité le ${dateComplete(new Date().toISOString())} par CabinetShield.`)),
    h("section", null, h("h3", null, "En bref"),
      h("p", null, nbAlertes === 0 && liste.length === 0
        ? "Aucune alerte ni aucun incident ce mois-ci."
        : `${pluriel(nbAlertes, "alerte", "alertes")} et ${pluriel(liste.length, "incident", "incidents")}` +
          `${ouverts ? `, dont ${pluriel(ouverts, "encore ouvert", "encore ouverts")}` : ""}.`),
      h("p", { class: "discret" }, "Une alerte est un signal à vérifier, pas la preuve d'une attaque.")),
    h("section", null, h("h3", null, "Alertes"),
      h("div", { class: "rapport-comptes" },
        tableauComptes("Par gravité", gravites.map((g, n) => [GRAVITES[g].nom, parGravite[n]])),
        tableauComptes("Par suivi", statuts.map((s, n) => [STATUTS[s], parStatut[n]])),
        tableauComptes("Par capteur", Object.values(SOURCES).map((s, n) => [s, parSource[n]])))),
    h("section", null, h("h3", null, "Incidents"),
      liste.length === 0 ? h("p", null, "Aucun incident.") : h("div", { class: "defilement" }, h("table", { class: "tableau" },
        h("thead", null, h("tr", null, ...["Incident", "Première alerte", "Dernière alerte", "Suivi"].map((t) => h("th", { scope: "col" }, t)),
          h("th", { scope: "col", class: "nombre" }, "Score"))),
        h("tbody", null, ...liste.map((i) => h("tr", null,
          h("td", null, i.titre),
          h("td", null, dateComplete(i.premiere_vue)),
          h("td", null, dateComplete(i.derniere_vue)),
          h("td", null, STATUTS_INCIDENT[i.statut] || i.statut),
          h("td", { class: "nombre" }, i.score))))))),
    h("section", null, h("h3", null, "État de la surveillance à la date d'édition"),
      h("ul", { class: "puces" },
        ...capteurs.capteurs.map((c) => h("li", null, `${c.libelle} : ${(ETATS_CAPTEUR[c.etat] || c.etat).toLowerCase()}.`)),
        h("li", null, `Journal d'audit : ${phraseJournal(journal).texte}`))),
    h("section", null, h("h3", null, "Comment lire ce rapport"),
      h("p", null, "Les alertes sont comptées dans le mois de leur dernière détection ; un incident figure dans chaque mois " +
        "où il a été actif. Les alertes et incidents traités sont supprimés à la fin de la durée de conservation : " +
        "un rapport ancien peut donc être incomplet. Les noms de fichiers des patients n'apparaissent jamais.")),
    h("p", { class: "signature impression-seulement" }, "Relu par :", h("span", null, "Date et signature :")));
  afficherNomCabinet();
  $("rapport-imprimer").disabled = false;
}

function afficherNomCabinet() {
  const zone = $("rapport-nom");
  if (zone) zone.textContent = $("rapport-cabinet").value.trim();
}

/* ---------- Démarrage et déconnexion ---------- */

/* Après une déconnexion, plus aucune donnée ne doit rester dans la page. */
function effacerDonnees() {
  ["liste", "liste-incidents", "incident", "appareils", "capteurs", "couverture", "rapport", "capteur", "journal",
    "repartition", "detail-technique", "detail-contexte"].forEach((id) => vider($(id)));
  ["detail-titre", "detail-explication", "detail-action", "titre-resume", "sous-phrase"].forEach((id) => { $(id).textContent = ""; });
  incidents.affiche = null;
  incidents.appareil = null;
  document.title = "CabinetShield";
}

function initPages() {
  const choix = $("rapport-mois");
  const jour = new Date();
  for (let n = 0; n < 12; n += 1) {
    const d = new Date(jour.getFullYear(), jour.getMonth() - n, 1);
    choix.append(h("option", { value: `${d.getFullYear()}-${String(d.getMonth() + 1).padStart(2, "0")}` }, nomMois(d)));
  }
  choix.addEventListener("change", () => rafraichir());
  $("rapport-cabinet").addEventListener("input", afficherNomCabinet);
  $("rapport-imprimer").addEventListener("click", () => window.print());
}
