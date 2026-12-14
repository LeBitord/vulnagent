import { test } from 'node:test';
import assert from 'node:assert/strict';
import { detecter, detecterDans } from '../shared/sensible.mjs';

const regles = (t) => detecter(t).map((f) => f.regle);

test('un inventaire ordinaire passe', () => {
  const inventaire = [
    'log4j-core 2.14.1 (Maven)',
    'jinja2==2.4.1',
    'lodash@4.17.15',
    'openssl version 1.1.1.1',
    'Django >= 3.2.0',
    'nginx v1.18.0',
    'Windows Server 2019 build 17763',
  ].join('\n');
  assert.deepEqual(detecter(inventaire), []);
});

test('refuse une adresse IP', () => {
  assert.deepEqual(regles('serveur web 192.168.1.20 sous nginx'), ['adresse-ip']);
  assert.deepEqual(regles('10.0.0.1:8080'), ['adresse-ip']);
});

test('refuse un nom de machine', () => {
  for (const t of ['srv-web01 10.20.30.40', 'DC01', 'PC-COMPTA-12', 'sql02 sous SQL Server 2019', 'hostname: bastion', 'nom de machine = PORTABLE-ALICE', 'intranet.corp.local', 'pc12.lan']) {
    assert.ok(regles(t).includes('nom-machine'), t);
  }
});

test('les paquets et produits ne sont pas pris pour des machines', () => {
  const inventaire = ['web3@1.10.0', 'vm2 3.9.17', 'Windows Server 2019', 'SQL Server 2022', 'app-root-path 3.1.0', 'db-migrate 0.11.13', 'pc-ble-driver 4.1.4', 'host-validation 2.0.1', 'express-session 1.17.0'].join('\n');
  assert.deepEqual(detecter(inventaire), []);
});

test('refuse un mot de passe et une adresse avec identifiants', () => {
  assert.ok(regles('password=Hunter22').includes('mot-de-passe'));
  assert.ok(regles('mot de passe : azerty123').includes('mot-de-passe'));
  assert.ok(regles('postgres://admin:s3cret@db/prod').includes('url-identifiants'));
});

test('refuse un mot de passe séparé de son mot-clé par quelques mots', () => {
  for (const ligne of ['mot de passe admin : Azerty123!', 'admin password is Azerty123!', 'mot de passe du compte sa = Azerty123!', 'le mot de passe est Azerty123!']) {
    assert.ok(regles(ligne).includes('mot-de-passe'), ligne);
  }
});

test('les paquets dont le nom contient token, secret ou passport passent', () => {
  const inventaire = ['jsonwebtoken@9.0.0', 'token-types: 5.0.1', '"token-types": "^5.0.1",', 'secret-handshake 1.1.20', 'passport-local@1.0.0', 'mdp-utils 2.0.0'].join('\n');
  assert.deepEqual(detecter(inventaire), []);
});

test('refuse les jetons et les clés', () => {
  assert.ok(regles('AKIAABCDEFGHIJKLMNOP').includes('jeton-cloud'));
  assert.ok(regles('ghp_' + 'a'.repeat(36)).includes('jeton-cloud'));
  assert.ok(regles('-----BEGIN RSA PRIVATE KEY-----').includes('cle-privee'));
  assert.ok(regles('eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.abcdefghijk').includes('jwt'));
});

test('refuse les données personnelles et bancaires', () => {
  assert.ok(regles('contact : jean.dupont@exemple.fr').includes('courriel'));
  assert.ok(regles('tel 06 12 34 56 78').includes('telephone'));
  assert.ok(regles('carte 4111 1111 1111 1111').includes('carte-bancaire'));
  assert.ok(regles('FR76 3000 6000 0112 3456 7890 189').includes('iban'));
  assert.ok(regles('NIR 1 85 05 78 006 084 36').includes('nir'));
});

test('une suite de chiffres qui ne passe pas Luhn n’est pas une carte', () => {
  assert.ok(!regles('build 1234567890123').includes('carte-bancaire'));
});

test('extrait masqué et numéro de ligne', () => {
  const [f] = detecter('ok\npassword=Hunter22');
  assert.equal(f.ligne, 2);
  assert.ok(!f.extrait.includes('Hunter22'));
});

test('cherche dans les arguments d’un outil', () => {
  assert.deepEqual(detecterDans({ paquets: [{ nom: 'x', note: 'admin@corp.fr' }] }).map((f) => f.regle), ['courriel']);
  assert.deepEqual(detecterDans({ paquets: [{ nom: 'lodash', version: '4.17.15' }] }), []);
});
