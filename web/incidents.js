/* CabinetShield : liste des incidents et page d'un incident (score expliqué, étapes, plan de
   réponse). Mêmes règles de sécurité que app.js : tout texte passe par h() ou textContent. */
"use strict";

const TAILLE_PAGE_INCIDENTS = 10;
const FILTRES_INCIDENTS = [["ouverts", "Ouverts"], ["a_examiner", "À examiner"], ["en_cours", "En cours"],
  ["traitee", "Traités"], ["", "Tous"]];
const STATUTS_INCIDENT = { a_examiner: "À examiner", en_cours: "En cours", traitee: "Traité" };

const incidents = { filtre: "ouverts", tri: "score", page: 1, appareil: null, affiche: null, plans: null };

/* Score sur 100 : le nombre est toujours écrit, la barre ne fait que l'illustrer. */
function jaugeScore(score, gravite) {
  const barre = h("span", { class: "jauge-barre" });
  barre.style.width = `${Math.max(0, Math.min(100, Number(score) || 0))}%`;
  return h("span", { class: `jauge g-${gravite}` },
    h("span", { class: "jauge-nombre" }, score),
    h("span", { class: "jauge-sur" }, "sur 100"),
    h("span", { class: "jauge-fond", "aria-hidden": "true" }, barre));
}

/* ---------- Liste ---------- */

function afficherResumeIncidents(resume) {
  const n = resume.incidents_ouverts;
  $("titre-incidents").textContent = n === 0 ? "Aucun incident ouvert"
    : pluriel(n, "incident ouvert", "incidents ouverts");
  $("sous-incidents").textContent = n === 0
    ? "Un incident regroupe les alertes d'une même attaque sur un même appareil."
    : `Commencez par le score le plus élevé (${resume.score_max} sur 100). Un incident regroupe les alertes ` +
      "d'une même attaque possible sur un même appareil : c'est un signal à vérifier, pas une preuve.";
}

function ligneIncident(i) {
  return h("li", null,
    h("a", { class: `ligne ligne-incident g-${i.gravite}${i.statut === "traitee" ? " ligne-traitee" : ""}`,
      href: `#incident/${i.id}`, data: { id: i.id } },
    jaugeScore(i.score, i.gravite),
    h("span", { class: "ligne-corps" },
      h("span", { class: "ligne-titre" }, i.scenario_libelle || i.titre),
      h("span", { class: "ligne-trajet" }, `Sur ${i.appareil}`)),
    h("span", { class: "ligne-droite" },
      etiquetteGravite(i.gravite),
      h("span", null, STATUTS_INCIDENT[i.statut] || i.statut),
      h("span", null, `${pluriel(i.nb_alertes, "alerte", "alertes")}, ${tempsRelatif(i.derniere_vue)}`))));
}

async function chargerIncidents(estActuelle) {
  const p = new URLSearchParams({ page: String(incidents.page), page_size: String(TAILLE_PAGE_INCIDENTS), tri: incidents.tri });
  if (incidents.filtre === "ouverts") p.set("ouverts", "1");
  else if (incidents.filtre) p.set("statut", incidents.filtre);
  if (incidents.appareil) p.set("appareil", incidents.appareil);
  const donnees = await api(`/api/incidents?${p}`);
  if (!estActuelle()) return;
  const bouton = $("retirer-appareil");
  bouton.hidden = !incidents.appareil;
  bouton.textContent = incidents.appareil ? `Appareil : ${incidents.appareil}. Voir tous les appareils` : "";
  redessiner($("liste-incidents"), donnees.incidents.map(ligneIncident));
  $("vide-incidents").hidden = donnees.incidents.length > 0;
  $("vide-incidents").textContent = incidents.filtre === "ouverts" && !incidents.appareil
    ? "Rien à traiter. Les nouveaux incidents apparaîtront ici automatiquement."
    : "Aucun incident ne correspond à ces filtres.";
  afficherPosition(donnees, "incidents-", "incident");
}

/* ---------- Plan de réponse ---------- */

async function chargerPlans() {
  if (!incidents.plans) {
    const reponse = await fetch("/ui/plans-reponse.json");
    if (!reponse.ok) throw new ErreurApi("plan indisponible", reponse.status);
    incidents.plans = await reponse.json();
  }
  return incidents.plans;
}

function imprimerPlan() {
  document.body.dataset.impression = "plan";
  window.print();
}

function blocPlan(plans, scenario) {
  const plan = plans && plans.plans[scenario];
  if (!plan) {
    return h("section", { class: "bloc" }, h("h2", null, "Que faire maintenant"),
      h("p", null, "Le plan de réponse n'est pas disponible ici. Suivez la version imprimée et appelez votre prestataire."));
  }
  const premieres = plan.actions.slice(0, 2);
  const suite = plan.actions.slice(2);
  const bouton = h("button", { type: "button", class: "bouton sans-impression" }, "Imprimer le plan");
  bouton.addEventListener("click", imprimerPlan);
  const action = (a) => h("li", null,
    h("span", { class: "plan-minute" }, a.minute === 0 ? "Tout de suite" : `Minute ${a.minute}`),
    h("span", { class: "plan-action" }, a.action),
    h("span", { class: "plan-qui" }, a.qui));
  return h("section", { class: "bloc plan", "aria-labelledby": "titre-plan" },
    h("div", { class: "bloc-tete" }, h("h2", { id: "titre-plan" }, "Que faire maintenant"), bouton),
    h("ol", { class: "plan-liste plan-premieres" }, ...premieres.map(action)),
    h("h3", null, "Ensuite, dans le premier quart d'heure"),
    h("ol", { class: "plan-liste" }, ...suite.map(action)),
    h("h3", null, "À ne pas faire"),
    h("ul", { class: "puces" }, ...plan.a_ne_pas_faire.map((t) => h("li", null, t))),
    h("h3", null, "Une fois l'urgence passée"),
    h("p", null, plan.ensuite),
    h("div", { class: "impression-seulement" },
      h("h3", null, "Contacts"),
      h("table", { class: "tableau" }, h("tbody", null,
        ...plans.contacts.map((c) => h("tr", null, h("th", { scope: "row" }, c), h("td", { class: "a-remplir" })))))));
}

/* ---------- Page d'un incident ---------- */

function viderIncident() {
  incidents.affiche = null;
  vider($("incident"));
}

function blocScore(i) {
  const lignes = i.score_detail.map((l) => h("tr", null,
    h("td", null, l.raison),
    h("td", { class: "nombre" }, l.points > 0 ? `+${l.points}` : l.points)));
  return h("section", { class: "bloc" },
    h("h2", null, "Pourquoi ce score"),
    h("table", { class: "tableau" },
      h("thead", null, h("tr", null, h("th", { scope: "col" }, "Raison"), h("th", { scope: "col", class: "nombre" }, "Points"))),
      h("tbody", null, ...lignes),
      h("tfoot", null, h("tr", null, h("th", { scope: "row" }, "Score de l'incident"), h("td", { class: "nombre" }, i.score)))));
}

function blocEtapes(i) {
  const vues = i.etapes.filter((e) => e.observee).length;
  return h("section", { class: "bloc" },
    h("h2", null, "Étapes de l'attaque"),
    h("p", { class: "discret" }, `${vues} sur ${i.etapes.length} ${vues > 1 ? "observées" : "observée"}. ` +
      "Une étape non observée a pu avoir lieu sans être vue."),
    h("ol", { class: "etapes" }, ...i.etapes.map((e) =>
      h("li", { class: e.observee ? "etape-vue" : "" },
        h("span", { class: "etape-nom" }, e.libelle),
        h("span", { class: "etape-etat" }, e.observee ? "Observée" : "Non observée")))));
}

function blocStatut(i) {
  const zone = h("div", { class: "statuts sans-impression", role: "group", "aria-label": "Suivi de l'incident" });
  Object.entries(STATUTS_INCIDENT).forEach(([valeur, libelle]) => {
    const bouton = h("button", { type: "button", "aria-pressed": String(i.statut === valeur), data: { statut: valeur } }, libelle);
    bouton.addEventListener("click", () => changerStatutIncident(i.id, valeur));
    zone.append(bouton);
  });
  return h("div", { class: "incident-suivi" }, zone,
    h("p", { class: "discret sans-impression" }, "Le statut choisi s'applique aussi à toutes les alertes de l'incident."),
    h("p", { id: "incident-retour", class: "retour", role: "status" }));
}

function dessinerIncident(i, plans) {
  const techniques = [...new Set(i.alertes.map((a) => a.mitre_id).filter(Boolean))].sort();
  const page = $("incident");
  vider(page);
  page.append(
    h("header", { class: "incident-tete" },
      h("div", null,
        h("h1", { tabindex: "-1" }, i.titre),
        h("p", { class: "sous-phrase" }, i.scenario_description),
        h("p", { class: "discret" }, `Du ${dateComplete(i.premiere_vue)} au ${dateComplete(i.derniere_vue)}. `,
          etiquetteGravite(i.gravite, "Gravité ")),
        techniques.length ? h("p", { class: "mitres" }, "Techniques MITRE ATT&CK : ",
          ...techniques.flatMap((t) => [badgeMitre(t), " "])) : null),
      jaugeScore(i.score, i.gravite)),
    blocStatut(i),
    blocPlan(plans, i.scenario),
    blocScore(i),
    blocEtapes(i),
    h("section", { class: "bloc bloc-alertes" },
      h("h2", null, pluriel(i.alertes.length, "alerte", "alertes")),
      h("ol", { class: "liste" }, ...i.alertes.map((a) => ligneAlerte(a, dateComplete)))));
}

async function chargerIncident(estActuelle) {
  const id = etat.incidentId;
  const [incident, plans] = await Promise.all([
    api(`/api/incidents/${id}`),
    chargerPlans().catch(() => null),       // sans plan, l'incident reste consultable
  ]);
  if (!estActuelle()) return;
  // Redessiner seulement si quelque chose a changé : quelqu'un est peut-être en train de lire
  // le plan ou de se déplacer au clavier.
  const contenu = JSON.stringify([incident, plans !== null]);
  if (contenu === incidents.affiche) return;
  const actif = $("incident").contains(document.activeElement) ? document.activeElement.dataset : null;
  dessinerIncident(incident, plans);
  incidents.affiche = contenu;
  if (actif) {
    const cible = [...$("incident").querySelectorAll("button")].find((b) =>
      (actif.id && b.dataset.id === actif.id) || (actif.statut && b.dataset.statut === actif.statut));
    (cible || $("incident").querySelector("h1")).focus();
  }
}

async function changerStatutIncident(id, statut) {
  let message, echec = false;
  try {
    await api(`/api/incidents/${id}/statut`, { method: "PATCH", corps: { statut } });
    message = `Statut mis à jour : ${STATUTS_INCIDENT[statut].toLowerCase()}.`;
    await rafraichir();
  } catch (e) {
    if (e.statut === 401) return;
    echec = true;
    message = `Le statut n'a pas pu être changé. ${e.message}`;
  }
  const retour = $("incident-retour");      // recréé par le rafraîchissement
  if (!retour || etat.incidentId !== id) return;
  retour.classList.toggle("retour-erreur", echec);
  retour.textContent = message;
}

function voirIncidentsDe(appareil) {
  incidents.appareil = appareil;
  incidents.page = 1;
  incidents.filtre = "ouverts";
  $("filtre-incidents").querySelectorAll("button").forEach((b) =>
    b.setAttribute("aria-pressed", String(b.dataset.valeur === "ouverts")));
  window.location.hash = "#incidents";
}

function initIncidents() {
  boutonsFiltre($("filtre-incidents"), FILTRES_INCIDENTS, incidents.filtre, (valeur) => {
    incidents.filtre = valeur;
    incidents.page = 1;
    rafraichir();
  });
  $("tri-incidents").addEventListener("change", (e) => { incidents.tri = e.target.value; incidents.page = 1; rafraichir(); });
  $("incidents-precedent").addEventListener("click", () => { if (incidents.page > 1) { incidents.page -= 1; rafraichir(); } });
  $("incidents-suivant").addEventListener("click", () => { incidents.page += 1; rafraichir(); });
  $("retirer-appareil").addEventListener("click", () => { incidents.appareil = null; incidents.page = 1; rafraichir(); });
  window.addEventListener("afterprint", () => { delete document.body.dataset.impression; });
}
