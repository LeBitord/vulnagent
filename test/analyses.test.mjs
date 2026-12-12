import { test } from 'node:test';
import assert from 'node:assert/strict';
import { expliquerEchec } from '../web/analyses.mjs';

const AVERTISSEMENT = 'Ignoring 13 permissions.allow entries from .claude/settings.json: this workspace has not been trusted.';

test('un quota atteint est expliqué en français', () => {
  const m = expliquerEchec("You've hit your 5-hour limit · resets 6:50pm (UTC)", AVERTISSEMENT);
  assert.match(m, /^Quota de l'abonnement Claude atteint \(remise à zéro : 6:50pm \(UTC\)\)/);
});

test('l’avertissement de confiance du dossier n’est pas pris pour la cause', () => {
  assert.equal(expliquerEchec('', `${AVERTISSEMENT}\nError: connexion refusée`), 'Error: connexion refusée');
  assert.equal(expliquerEchec('', AVERTISSEMENT), 'Claude Code s’est arrêté en erreur');
});
