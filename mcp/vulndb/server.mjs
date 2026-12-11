#!/usr/bin/env node
// Serveur MCP « vulndb » en stdio, pour le développement (inspecteur MCP). L'application le sert en HTTP.
import { StdioServerTransport } from '@modelcontextprotocol/sdk/server/stdio.js';
import { creerServeurMcp } from './outils.mjs';

await creerServeurMcp().connect(new StdioServerTransport());
