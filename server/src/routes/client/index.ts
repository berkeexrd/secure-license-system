import type { FastifyInstance } from 'fastify';
import type { ServerContext } from '../../types.js';
import { registerClientAccountRoutes } from './account-routes.js';
import { registerClientCoreRoutes } from './core-routes.js';
import { registerClientVaultRoutes } from './vault-routes.js';

export function registerClientRoutes(app: FastifyInstance, ctx: ServerContext): void {
  registerClientCoreRoutes(app, ctx);
  registerClientAccountRoutes(app, ctx);
  registerClientVaultRoutes(app, ctx);
}
